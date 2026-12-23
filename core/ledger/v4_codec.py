"""Holmes V4 byte-compatible BLAKE3 ledger codec (`events.jsonl`, `.lock`, `artifacts/<blake3>`).

Exact cryptographic & storage parity with `crates/holmes-kernel/src/{events.rs, store.rs}`:
- Lock file: `<case_dir>/.lock` (`0600`, `O_NOFOLLOW`, POSIX `fcntl.flock` shared/exclusive)
- Ledger hash: `BLAKE3(b"holmes-v4-ledger-entry\\0" + compact_json([revision, timestamp_ms, prev_hash, actor, actor_id, raw_event]))`
- Verification uses raw `"event"` JSON byte slicing (100% equivalent to `LedgerEntry::verify_raw_line`)
- Artifacts: flat `<case_dir>/artifacts/<blake3_hex>` (matching `CaseStore::store_artifact`),
  with read fallback to sharded `<case_dir>/artifacts/<2-char>/<blake3_hex>`
- Partial-write rollback via `os.ftruncate(fd, prior_len)` + `os.fsync(fd)`.
"""

from __future__ import annotations

import contextlib
import copy
import json
import os
import stat
import tempfile
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

try:
    import fcntl  # type: ignore
except ImportError:  # pragma: no cover
    fcntl = None

from ..models import (
    ActorRole,
    ArtifactMeta,
    GENESIS_PREV_HASH,
    KernelError,
    MAX_ARTIFACT_BYTES,
    RevisionConflictError,
    TamperDetectedError,
    default_boundary_policy,
    ensure,
    unix_millis,
    valid_hash,
    valid_id,
)
from ..state_fold import (
    CaseState,
    get_cached_state,
    invalidate_cached_state,
    put_cached_state,
)
from .blake3_pure import blake3_hex

V4_HASH_DOMAIN = b"holmes-v4-ledger-entry\0"
_JSON_DECODER = json.JSONDecoder()


def _ensure_private_dir(path: Path) -> None:
    path.mkdir(parents=True, exist_ok=True)
    st = os.lstat(path)
    if not stat.S_ISDIR(st.st_mode):
        raise KernelError(f"path must be a real directory, not a symlink: {path}")
    if hasattr(os, "geteuid") and st.st_uid != os.geteuid():
        raise KernelError(f"directory must be owned by current user: {path}")
    if stat.S_IMODE(st.st_mode) & 0o077:
        os.chmod(path, 0o700)


def _open_private_regular(path: Path, flags: int, mode: int = 0o600) -> int:
    nofollow = getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(str(path), flags | nofollow, mode)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise KernelError(f"path must be a regular non-symlink file: {path}")
        if hasattr(os, "geteuid") and st.st_uid != os.geteuid():
            raise KernelError(f"file must be owned by current user: {path}")
        if stat.S_IMODE(st.st_mode) & 0o077:
            os.fchmod(fd, 0o600)
        return fd
    except Exception:
        os.close(fd)
        raise


def _extract_raw_event_slice(raw_line: str) -> bytes:
    """Extract the exact verbatim JSON slice of the top-level `"event"` field.

    Mirrors Rust `LedgerEntry::verify_raw_line` (`&serde_json::value::RawValue`)
    so historical lines validate regardless of field reordering or newly added
    `#[serde(default)]` struct fields.
    """
    n = len(raw_line)
    i = 0
    while i < n and raw_line[i].isspace():
        i += 1
    if i >= n or raw_line[i] != "{":
        raise TamperDetectedError("V4 ledger line must be a JSON object")
    i += 1
    while i < n:
        while i < n and raw_line[i].isspace():
            i += 1
        if i < n and raw_line[i] == "}":
            break
        key, next_i = _JSON_DECODER.raw_decode(raw_line, i)
        if not isinstance(key, str):
            raise TamperDetectedError("invalid JSON object key in V4 ledger line")
        i = next_i
        while i < n and raw_line[i].isspace():
            i += 1
        if i >= n or raw_line[i] != ":":
            raise TamperDetectedError("missing ':' after key in V4 ledger line")
        i += 1
        while i < n and raw_line[i].isspace():
            i += 1
        val_start = i
        _, val_end = _JSON_DECODER.raw_decode(raw_line, val_start)
        if key == "event":
            return raw_line[val_start:val_end].encode("utf-8")
        i = val_end
        while i < n and raw_line[i].isspace():
            i += 1
        if i < n and raw_line[i] == ",":
            i += 1
    raise TamperDetectedError("V4 ledger line missing top-level 'event' field")


def compute_v4_entry_hash_from_raw(
    revision: int,
    timestamp_ms: int,
    prev_hash: str,
    actor: str,
    actor_id: str,
    raw_event_bytes: bytes,
) -> str:
    """Byte-identical to `holmes_kernel::events::LedgerEntry::compute_hash`."""
    prefix = json.dumps(
        [revision, timestamp_ms, prev_hash, actor, actor_id],
        ensure_ascii=False,
        separators=(",", ":"),
    ).encode("utf-8")
    # Replace closing ']' with ',' + raw_event_bytes + ']'
    payload = prefix[:-1] + b"," + raw_event_bytes + b"]"
    return blake3_hex(V4_HASH_DOMAIN + payload)


def serialize_v4_entry_line(
    revision: int,
    timestamp_ms: int,
    prev_hash: str,
    actor: str,
    actor_id: str,
    event_dict: Dict[str, Any],
) -> Tuple[str, bytes]:
    """Serialize one `LedgerEntry` line using the exact same `event_bytes` hashed by BLAKE3."""
    event_bytes = json.dumps(event_dict, ensure_ascii=False, separators=(",", ":")).encode(
        "utf-8"
    )
    entry_hash = compute_v4_entry_hash_from_raw(
        revision, timestamp_ms, prev_hash, actor, actor_id, event_bytes
    )
    head_json = json.dumps(
        {
            "revision": revision,
            "timestamp_ms": timestamp_ms,
            "prev_hash": prev_hash,
            "hash": entry_hash,
            "actor": actor,
            "actor_id": actor_id,
        },
        ensure_ascii=False,
        separators=(",", ":"),
    ).encode("utf-8")
    line_bytes = head_json[:-1] + b',"event":' + event_bytes + b"}\n"
    return entry_hash, line_bytes


def verify_v4_raw_line(
    raw_line: str, expected_revision: int, expected_prev_hash: str
) -> Dict[str, Any]:
    """Parse and cryptographically verify one V4 `events.jsonl` line."""
    try:
        entry = json.loads(raw_line)
    except json.JSONDecodeError as exc:
        raise TamperDetectedError(f"corrupt JSON in V4 ledger at rev {expected_revision}: {exc}") from exc
    if not isinstance(entry, dict):
        raise TamperDetectedError(f"V4 ledger line at rev {expected_revision} is not an object")
    rev = entry.get("revision")
    if rev != expected_revision:
        raise TamperDetectedError(
            f"V4 revision mismatch: expected {expected_revision}, got {rev!r}"
        )
    prev_h = entry.get("prev_hash")
    if prev_h != expected_prev_hash:
        raise TamperDetectedError(
            f"V4 hash chain broken at rev {expected_revision}: prev_hash mismatch"
        )
    raw_event_bytes = _extract_raw_event_slice(raw_line)
    computed = compute_v4_entry_hash_from_raw(
        int(entry["revision"]),
        int(entry["timestamp_ms"]),
        str(entry["prev_hash"]),
        str(entry["actor"]),
        str(entry["actor_id"]),
        raw_event_bytes,
    )
    if entry.get("hash") != computed:
        raise TamperDetectedError(
            f"V4 BLAKE3 hash mismatch at rev {expected_revision}: "
            f"stored={entry.get('hash')!r} computed={computed!r}"
        )
    return entry


class V4CaseCodec:
    """Persistent, locked, fail-closed Holmes V4 CaseStore compatible with Rust `holmes-kernel`."""

    def __init__(self, directory: Path) -> None:
        self.directory = Path(directory).expanduser().resolve()

    @property
    def ledger_path(self) -> Path:
        return self.directory / "events.jsonl"

    @property
    def lock_path(self) -> Path:
        return self.directory / ".lock"

    @property
    def artifacts_dir(self) -> Path:
        return self.directory / "artifacts"

    @property
    def workspace_dir(self) -> Path:
        return self.directory / "workspace"

    @property
    def vault_dir(self) -> Path:
        return self.directory / "vault"

    @property
    def logs_dir(self) -> Path:
        return self.directory / "logs"

    @property
    def leases_path(self) -> Path:
        return self.directory / "leases.json"

    @contextlib.contextmanager
    def _lock(self, exclusive: bool) -> Iterable[None]:
        _ensure_private_dir(self.directory)
        fd = _open_private_regular(self.lock_path, os.O_CREAT | os.O_RDWR, 0o600)
        try:
            if fcntl is not None:
                fcntl.flock(fd, fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH)
            try:
                yield
            finally:
                if fcntl is not None:
                    fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)

    def _load_or_replay_unlocked(self) -> Tuple[CaseState, List[Dict[str, Any]]]:
        """Replay (with incremental tail cache when available) and verify full BLAKE3 chain."""
        if not self.ledger_path.exists():
            return CaseState(), []

        fd = _open_private_regular(self.ledger_path, os.O_RDONLY)
        try:
            file_len = os.fstat(fd).st_size
            raw_bytes = os.read(fd, file_len) if file_len > 0 else b""
        finally:
            os.close(fd)

        # Fast path: exact byte-length match on cache
        cached = get_cached_state(self.ledger_path, file_len)
        if cached is not None:
            cached_len, cached_head, cached_state = cached
            if cached_len == file_len:
                return cached_state, []
            # Incremental tail replay when prefix length strictly grew
            tail_bytes = raw_bytes[cached_len:]
            if tail_bytes and (cached_len == 0 or raw_bytes[cached_len - 1 : cached_len] == b"\n"):
                try:
                    state = cached_state
                    entries: List[Dict[str, Any]] = []
                    expected_rev = state.revision + 1
                    expected_prev = cached_head
                    for line_b in tail_bytes.splitlines():
                        line_s = line_b.decode("utf-8").strip()
                        if not line_s:
                            continue
                        entry = verify_v4_raw_line(line_s, expected_rev, expected_prev)
                        state.apply_v4_entry(entry)
                        entries.append(entry)
                        expected_rev += 1
                        expected_prev = str(entry["hash"])
                    put_cached_state(self.ledger_path, file_len, state.head_hash, state)
                    return state, entries
                except Exception:
                    invalidate_cached_state(self.ledger_path)

        # Full cold verification & replay
        state = CaseState()
        entries = []
        expected_rev = 1
        expected_prev = GENESIS_PREV_HASH
        for line_b in raw_bytes.splitlines():
            line_s = line_b.decode("utf-8").strip()
            if not line_s:
                continue
            entry = verify_v4_raw_line(line_s, expected_rev, expected_prev)
            state.apply_v4_entry(entry)
            entries.append(entry)
            expected_rev += 1
            expected_prev = str(entry["hash"])
        if state.initialized:
            put_cached_state(self.ledger_path, file_len, state.head_hash, state)
        return state, entries

    def load_state(self) -> CaseState:
        with self._lock(exclusive=False):
            state, _ = self._load_or_replay_unlocked()
            return state

    def verify_integrity(self) -> Dict[str, Any]:
        """Force full cold BLAKE3 chain verification (bypassing memory cache)."""
        invalidate_cached_state(self.ledger_path)
        with self._lock(exclusive=False):
            state, entries = self._load_or_replay_unlocked()
            ensure(state.initialized, f"V4 case not initialized: {self.directory}")
            return {
                "ok": True,
                "format": "v4",
                "case_id": state.case_id,
                "revision": state.revision,
                "head_hash": state.head_hash,
                "event_count": len(entries),
            }

    def read_events(self) -> List[Dict[str, Any]]:
        invalidate_cached_state(self.ledger_path)
        with self._lock(exclusive=False):
            _, entries = self._load_or_replay_unlocked()
            return entries

    def open_case(
        self,
        case_id: str,
        objective: str,
        targets: List[Dict[str, Any]],
        *,
        policy: Optional[Dict[str, Any]] = None,
        actor: str = ActorRole.OPERATOR.value,
        actor_id: str = "operator",
        program_id: Optional[str] = None,
        program_name: Optional[str] = None,
    ) -> CaseState:
        ensure(valid_id(case_id), f"invalid case_id: {case_id!r}")
        ensure(bool(objective.strip()), "objective must be non-empty")
        _ensure_private_dir(self.directory)
        _ensure_private_dir(self.artifacts_dir)
        _ensure_private_dir(self.workspace_dir)
        _ensure_private_dir(self.logs_dir)
        _ensure_private_dir(self.vault_dir)

        ev: Dict[str, Any] = {
            "type": "case_opened",
            "case_id": case_id,
            "objective": objective,
            "targets": copy.deepcopy(targets),
            "policy": copy.deepcopy(policy) if policy is not None else default_boundary_policy(),
        }
        if program_id is not None:
            ev["program_id"] = program_id
        if program_name is not None:
            ev["program_name"] = program_name
        return self.append_event(
            event=ev, actor=actor, actor_id=actor_id, expected_revision=0
        )

    def append_event(
        self,
        event: Dict[str, Any],
        *,
        actor: str = ActorRole.LEAD.value,
        actor_id: str = "host-main",
        expected_revision: Optional[int] = None,
        timestamp_ms: Optional[int] = None,
    ) -> CaseState:
        ensure(valid_id(actor_id), f"actor_id is invalid: {actor_id!r}")
        with self._lock(exclusive=True):
            state, _ = self._load_or_replay_unlocked()
            if expected_revision is not None and state.revision != expected_revision:
                raise RevisionConflictError(expected_revision, state.revision)

            rev = state.revision + 1
            ts = int(timestamp_ms) if timestamp_ms is not None else unix_millis()
            prev_hash = state.head_hash
            entry_hash, line_bytes = serialize_v4_entry_line(
                rev, ts, prev_hash, actor, actor_id, event
            )
            entry_obj = {
                "revision": rev,
                "timestamp_ms": ts,
                "prev_hash": prev_hash,
                "hash": entry_hash,
                "actor": actor,
                "actor_id": actor_id,
                "event": event,
            }

            # Validate against a cloned state BEFORE touching disk
            next_state = copy.deepcopy(state)
            next_state.apply_v4_entry(entry_obj)

            fd = _open_private_regular(self.ledger_path, os.O_CREAT | os.O_RDWR, 0o600)
            try:
                prior_len = os.fstat(fd).st_size
                to_write = line_bytes
                if prior_len > 0:
                    os.lseek(fd, -1, os.SEEK_END)
                    if os.read(fd, 1) != b"\n":
                        to_write = b"\n" + to_write
                os.lseek(fd, 0, os.SEEK_END)
                try:
                    view = memoryview(to_write)
                    written = 0
                    while written < len(view):
                        written += os.write(fd, view[written:])
                    os.fsync(fd)
                except OSError:
                    try:
                        os.ftruncate(fd, prior_len)
                        os.fsync(fd)
                    finally:
                        invalidate_cached_state(self.ledger_path)
                    raise
                new_len = os.fstat(fd).st_size
            finally:
                os.close(fd)

            put_cached_state(self.ledger_path, new_len, next_state.head_hash, next_state)
            return next_state

    def store_artifact(
        self,
        data: bytes,
        *,
        media_type: str = "text/plain",
        label: str = "artifact",
        actor: str = ActorRole.RUNTIME.value,
        actor_id: str = "host-runtime",
    ) -> ArtifactMeta:
        """Write raw bytes atomically to flat `artifacts/<blake3>` and register on ledger."""
        ensure(
            len(data) <= MAX_ARTIFACT_BYTES,
            f"artifact exceeds {MAX_ARTIFACT_BYTES} byte limit",
        )
        digest = blake3_hex(data)
        _ensure_private_dir(self.directory)
        _ensure_private_dir(self.artifacts_dir)
        dest = self.artifacts_dir / digest
        if not (dest.is_file() and dest.stat().st_size == len(data)):
            fd, tmp_path = tempfile.mkstemp(
                prefix=f".tmp.{os.getpid()}.", dir=str(self.artifacts_dir)
            )
            try:
                with os.fdopen(fd, "wb") as handle:
                    handle.write(data)
                    handle.flush()
                    os.fsync(handle.fileno())
                os.chmod(tmp_path, 0o600)
                os.replace(tmp_path, dest)
            finally:
                if os.path.exists(tmp_path):
                    os.unlink(tmp_path)

        meta = ArtifactMeta(
            hash=digest,
            media_type=media_type,
            label=label,
            byte_len=len(data),
            captured_at_ms=unix_millis(),
            captured_by=actor_id,
        )
        self.append_event(
            event={"type": "artifact_registered", "meta": meta.to_dict()},
            actor=actor,
            actor_id=actor_id,
        )
        return meta

    def read_artifact(self, digest: str) -> bytes:
        ensure(valid_hash(digest), f"malformed artifact hash: {digest!r}")
        flat_path = self.artifacts_dir / digest
        sharded_path = self.artifacts_dir / digest[:2] / digest
        target = flat_path if flat_path.is_file() else sharded_path
        if not target.is_file():
            raise FileNotFoundError(f"artifact not found: {digest}")
        raw = target.read_bytes()
        if blake3_hex(raw) != digest:
            raise TamperDetectedError(f"artifact integrity failure for {digest}")
        return raw

    def update_lease(self, intent_id: str, worker_id: str, expires_at_ms: int) -> None:
        """Atomically persist sidecar worker lease heartbeat (`leases.json`)."""
        with self._lock(exclusive=True):
            leases: Dict[str, Any] = {}
            if self.leases_path.is_file():
                try:
                    leases = json.loads(self.leases_path.read_text(encoding="utf-8"))
                except (OSError, json.JSONDecodeError):
                    leases = {}
            leases[intent_id] = {
                "worker_id": worker_id,
                "expires_at_ms": int(expires_at_ms),
                "updated_at_ms": unix_millis(),
            }
            fd, tmp_path = tempfile.mkstemp(prefix=".leases.", dir=str(self.directory))
            try:
                with os.fdopen(fd, "w", encoding="utf-8") as handle:
                    json.dump(leases, handle, ensure_ascii=False, indent=2, sort_keys=True)
                    handle.write("\n")
                    handle.flush()
                    os.fsync(handle.fileno())
                os.chmod(tmp_path, 0o600)
                os.replace(tmp_path, self.leases_path)
            finally:
                if os.path.exists(tmp_path):
                    os.unlink(tmp_path)
