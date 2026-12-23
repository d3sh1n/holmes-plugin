"""Cross-case redacted Mind Palace store (`EpisodicCard` / `MechanismTemplate`).

File-format compatible with Rust `holmes_kernel::mind_palace::MindPalaceStore`:
- `<palace_dir>/index.json` + `<palace_dir>/.lock` (`0600`, `O_NOFOLLOW`, `fcntl.flock`)
- `IndexDocument`: `{"schema_version": 1, "entries": {id: MindPalaceEntry}, "digest": blake3_hex(compact_json(entries))}`
- Rejects publishing cards containing inline credentials or raw target hostnames
- Enforces `allowed_case_ids` ACL, `expires_at_ms` TTL, and `revoked` filtering
- Tags all search hits with explicit non-evidence prior notice.
"""

from __future__ import annotations

import contextlib
import copy
import json
import os
import re
import stat
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set
from urllib.parse import urlparse

try:
    import fcntl  # type: ignore
except ImportError:  # pragma: no cover
    fcntl = None

from .ledger.blake3_pure import blake3_hex
from .models import (
    ActorRole,
    FindingClass,
    KernelError,
    LedgerFormat,
    MAX_SUMMARY_BYTES,
    MAX_TEXT_BYTES,
    TamperDetectedError,
    ensure,
    has_inline_credentials,
    unix_millis,
    valid_id,
    valid_text,
)

MIND_PALACE_SCHEMA_VERSION = 1
MAX_MIND_PALACE_ENTRIES = 2048
DEFAULT_TTL_MS = 90 * 24 * 60 * 60 * 1000  # 90 days
EPISTEMIC_PRIOR_NOTICE = "PRIOR_MECHANISM_HINT_ONLY — NOT_EVIDENCE_FOR_CURRENT_CASE"


def _compact_json_bytes(obj: Any) -> bytes:
    return json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def _digest_entries(entries_dict: Dict[str, Dict[str, Any]]) -> str:
    # Rust `BTreeMap<String, MindPalaceEntry>` serializes outer map keys in sorted order
    ordered = {k: entries_dict[k] for k in sorted(entries_dict.keys())}
    return blake3_hex(_compact_json_bytes(ordered))


@dataclass
class EpisodicCard:
    """Exact Rust `holmes_kernel::mind_palace::EpisodicCard` schema."""

    id: str
    title: str
    finding_class: str
    mechanism: str
    invariant_pattern: str
    verification_hint: str
    source_case_id: str
    published_at_ms: int
    signals: List[str] = field(default_factory=list)
    tags: List[str] = field(default_factory=list)
    mechanism_template: Optional[Dict[str, Any]] = None

    def validate(self, forbidden_hosts: Sequence[str] = ()) -> None:
        ensure(valid_id(self.id), f"episodic card id invalid: {self.id!r}")
        ensure(valid_text(self.title, 256), "episodic card title invalid")
        ensure(valid_text(self.mechanism, MAX_TEXT_BYTES), "episodic card mechanism invalid")
        ensure(
            valid_text(self.invariant_pattern, MAX_SUMMARY_BYTES),
            "episodic card invariant_pattern must be non-empty and <= 512 bytes",
        )
        ensure(
            valid_text(self.verification_hint, MAX_TEXT_BYTES),
            "episodic card verification_hint invalid",
        )
        ensure(len(self.tags) <= 16, "episodic card tags cannot exceed 16")

        # Strict secret & target-host leakage check across all text fields
        serialized = json.dumps(self.to_dict(), ensure_ascii=False)
        ensure(
            not has_inline_credentials(serialized),
            "episodic card rejected: contains inline credentials/tokens/cookies",
        )
        low = serialized.lower()
        for host in forbidden_hosts:
            h = (host or "").strip().lower().rstrip(".")
            if len(h) >= 4 and re.search(rf"(?<![a-z0-9]){re.escape(h)}(?![a-z0-9])", low):
                raise KernelError(
                    f"episodic card rejected: leaks target-specific host/identifier {h!r}"
                )

    def to_dict(self) -> Dict[str, Any]:
        out: Dict[str, Any] = {
            "id": self.id,
            "title": self.title,
            "class": self.finding_class,
            "mechanism": self.mechanism,
            "invariant_pattern": self.invariant_pattern,
            "signals": list(self.signals),
            "verification_hint": self.verification_hint,
            "tags": sorted(set(str(t).strip().lower() for t in self.tags if str(t).strip())),
            "source_case_id": self.source_case_id,
            "published_at_ms": int(self.published_at_ms),
        }
        if self.mechanism_template is not None:
            out["mechanism_template"] = copy.deepcopy(self.mechanism_template)
        return out

    @classmethod
    def from_dict(cls, d: Dict[str, Any]) -> "EpisodicCard":
        return cls(
            id=str(d["id"]),
            title=str(d["title"]),
            finding_class=str(d.get("class", FindingClass.WEB_API.value)),
            mechanism=str(d["mechanism"]),
            invariant_pattern=str(d["invariant_pattern"]),
            signals=list(d.get("signals") or []),
            verification_hint=str(d["verification_hint"]),
            tags=sorted(set(d.get("tags") or [])),
            source_case_id=str(d.get("source_case_id", "unknown")),
            published_at_ms=int(d.get("published_at_ms", 0)),
            mechanism_template=copy.deepcopy(d["mechanism_template"])
            if d.get("mechanism_template")
            else None,
        )


def collect_case_forbidden_terms(state: Any) -> List[str]:
    terms: Set[str] = set()
    for spec in (state.targets or {}).values():
        kind = str(spec.get("kind", "")).lower()
        if kind == "web_origin" and spec.get("origin"):
            p = urlparse(str(spec["origin"]))
            if p.hostname:
                terms.add(p.hostname.lower().rstrip("."))
        elif kind == "domain_wildcard" and spec.get("pattern"):
            terms.add(str(spec["pattern"]).strip().lower().lstrip("*."))
        elif kind == "host_port" and spec.get("host"):
            terms.add(str(spec["host"]).strip().lower().rstrip("."))
        elif kind == "organization" and spec.get("name"):
            terms.add(str(spec["name"]).strip().lower())
    if getattr(state, "program_name", None):
        terms.add(str(state.program_name).strip().lower())
    return sorted(t for t in terms if len(t) >= 4)


class MindPalaceStore:
    """File-backed private Mind Palace store with BLAKE3 integrity digest, ACL & TTL."""

    def __init__(self, directory: Path) -> None:
        self.directory = Path(directory).expanduser().resolve()

    @property
    def index_path(self) -> Path:
        return self.directory / "index.json"

    @property
    def lock_path(self) -> Path:
        return self.directory / ".lock"

    def _ensure_dir(self) -> None:
        self.directory.mkdir(parents=True, exist_ok=True)
        st = os.lstat(self.directory)
        ensure(stat.S_ISDIR(st.st_mode), f"Mind Palace dir cannot be a symlink: {self.directory}")
        if stat.S_IMODE(st.st_mode) & 0o077:
            os.chmod(self.directory, 0o700)

    @contextlib.contextmanager
    def _lock(self, exclusive: bool) -> Iterable[None]:
        self._ensure_dir()
        nofollow = getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(str(self.lock_path), os.O_CREAT | os.O_RDWR | nofollow, 0o600)
        try:
            st = os.fstat(fd)
            ensure(stat.S_ISREG(st.st_mode), "Mind Palace lock must be a regular file")
            if fcntl is not None:
                fcntl.flock(fd, fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH)
            try:
                yield
            finally:
                if fcntl is not None:
                    fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)

    def _load_unlocked(self) -> Dict[str, Any]:
        if not self.index_path.exists():
            empty: Dict[str, Dict[str, Any]] = {}
            return {
                "schema_version": MIND_PALACE_SCHEMA_VERSION,
                "entries": empty,
                "digest": _digest_entries(empty),
            }
        nofollow = getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(str(self.index_path), os.O_RDONLY | nofollow)
        try:
            st = os.fstat(fd)
            ensure(stat.S_ISREG(st.st_mode), "Mind Palace index.json must be a regular file")
            raw = os.read(fd, st.st_size)
        finally:
            os.close(fd)

        doc = json.loads(raw.decode("utf-8"))
        if doc.get("schema_version") != MIND_PALACE_SCHEMA_VERSION:
            raise TamperDetectedError("Mind Palace unsupported schema_version")
        entries = doc.get("entries")
        if not isinstance(entries, dict):
            raise TamperDetectedError("Mind Palace entries must be a JSON object")
        expected_digest = _digest_entries(entries)
        if doc.get("digest") != expected_digest:
            raise TamperDetectedError(
                f"Mind Palace digest mismatch: stored={doc.get('digest')!r} computed={expected_digest!r}"
            )
        return doc

    def _save_unlocked(self, doc: Dict[str, Any]) -> None:
        entries = doc["entries"]
        ensure(len(entries) <= MAX_MIND_PALACE_ENTRIES, "Mind Palace entry limit exceeded")
        ordered = {k: entries[k] for k in sorted(entries.keys())}
        out_doc = {
            "schema_version": MIND_PALACE_SCHEMA_VERSION,
            "entries": ordered,
            "digest": _digest_entries(ordered),
        }
        payload = json.dumps(out_doc, ensure_ascii=False, indent=2).encode("utf-8") + b"\n"
        fd, tmp_path = tempfile.mkstemp(prefix=".mp.", dir=str(self.directory))
        try:
            with os.fdopen(fd, "wb") as handle:
                handle.write(payload)
                handle.flush()
                os.fsync(handle.fileno())
            os.chmod(tmp_path, 0o600)
            os.replace(tmp_path, self.index_path)
        finally:
            if os.path.exists(tmp_path):
                os.unlink(tmp_path)

    def publish_card(
        self,
        card: EpisodicCard,
        *,
        kind: str = "episodic_card",
        target_hint: Optional[str] = None,
        allowed_case_ids: Sequence[str] = (),
        ttl_ms: int = DEFAULT_TTL_MS,
        forbidden_hosts: Sequence[str] = (),
        now_ms: Optional[int] = None,
    ) -> Dict[str, Any]:
        """Validate, redact-check, and persist an `EpisodicCard` into `index.json`."""
        ensure(kind in {"episodic_card", "historical_hint"}, f"invalid MindPalaceKind: {kind!r}")
        card.validate(forbidden_hosts=forbidden_hosts)
        if target_hint:
            ensure(
                not has_inline_credentials(target_hint),
                "target_hint cannot contain inline credentials",
            )
        now = int(now_ms) if now_ms is not None else unix_millis()
        entry: Dict[str, Any] = {
            "id": card.id,
            "kind": kind,
            "card": card.to_dict(),
            "allowed_case_ids": sorted(set(str(c) for c in allowed_case_ids if str(c).strip())),
            "published_at_ms": now,
            "expires_at_ms": now + max(1_000, int(ttl_ms)),
            "revoked": False,
        }
        if target_hint is not None:
            entry["target_hint"] = target_hint

        with self._lock(exclusive=True):
            doc = self._load_unlocked()
            doc["entries"][card.id] = entry
            self._save_unlocked(doc)
            return copy.deepcopy(entry)

    def revoke(self, entry_id: str) -> bool:
        with self._lock(exclusive=True):
            doc = self._load_unlocked()
            if entry_id not in doc["entries"]:
                return False
            doc["entries"][entry_id]["revoked"] = True
            self._save_unlocked(doc)
            return True

    def entry_count(self) -> int:
        with self._lock(exclusive=False):
            doc = self._load_unlocked()
            return len(doc.get("entries") or {})

    def seed_from_jsonl(self, jsonl_path: Path, *, ttl_ms: int = DEFAULT_TTL_MS * 4) -> int:
        """Idempotently load credential-free seed mechanism cards from a JSONL file."""
        src = Path(jsonl_path)
        if not src.is_file():
            return 0
        added = 0
        now = unix_millis()
        with self._lock(exclusive=True):
            doc = self._load_unlocked()
            for raw_line in src.read_text(encoding="utf-8").splitlines():
                line = raw_line.strip()
                if not line:
                    continue
                card = EpisodicCard.from_dict(json.loads(line))
                card.validate()
                if card.id in doc["entries"]:
                    continue
                doc["entries"][card.id] = {
                    "id": card.id,
                    "kind": "episodic_card",
                    "card": card.to_dict(),
                    "allowed_case_ids": [],
                    "published_at_ms": now,
                    "expires_at_ms": now + max(1_000, int(ttl_ms)),
                    "revoked": False,
                }
                added += 1
            if added > 0:
                self._save_unlocked(doc)
        return added

    def search(
        self,
        *,
        text: Optional[str] = None,
        tag: Optional[str] = None,
        finding_class: Optional[str] = None,
        current_case_id: Optional[str] = None,
        now_ms: Optional[int] = None,
        limit: int = 5,
    ) -> Dict[str, Any]:
        """Search active, non-expired, ACL-authorized cards with explicit prior-hint notice."""
        now = int(now_ms) if now_ms is not None else unix_millis()
        q_tokens = [t for t in re.split(r"[^a-z0-9_]+", (text or "").lower()) if len(t) >= 2]
        want_tag = (tag or "").strip().lower()
        want_cls = (finding_class or "").strip().lower()
        cap = max(1, min(20, int(limit)))

        with self._lock(exclusive=False):
            doc = self._load_unlocked()

        scored: List[tuple[int, str, Dict[str, Any]]] = []
        for eid, entry in doc["entries"].items():
            if entry.get("revoked"):
                continue
            if int(entry.get("expires_at_ms", 0)) <= now:
                continue
            acl = entry.get("allowed_case_ids") or []
            if acl and (not current_case_id or current_case_id not in acl):
                continue

            card = entry.get("card") or {}
            c_cls = str(card.get("class", "")).lower()
            c_tags = [str(t).lower() for t in (card.get("tags") or [])]
            if want_cls and c_cls != want_cls:
                continue
            if want_tag and want_tag not in c_tags:
                continue

            haystack = " ".join(
                [
                    str(card.get("title", "")),
                    str(card.get("mechanism", "")),
                    str(card.get("invariant_pattern", "")),
                    " ".join(str(s) for s in (card.get("signals") or [])),
                    " ".join(c_tags),
                    str(entry.get("target_hint") or ""),
                ]
            ).lower()

            score = 1
            if q_tokens:
                hits = sum(1 for tok in q_tokens if tok in haystack)
                if hits == 0:
                    continue
                score += hits * 10
            if want_tag:
                score += 5
            if want_cls:
                score += 5

            hit_obj: Dict[str, Any] = {
                "id": entry["id"],
                "kind": entry["kind"],
                "title": card.get("title", ""),
                "class": card.get("class", FindingClass.WEB_API.value),
                "mechanism": card.get("mechanism", ""),
                "invariant_pattern": card.get("invariant_pattern", ""),
                "signals": list(card.get("signals") or []),
                "verification_hint": card.get("verification_hint", ""),
                "tags": sorted(set(c_tags)),
                "source_case_id": card.get("source_case_id", ""),
                "expires_at_ms": int(entry.get("expires_at_ms", 0)),
                "epistemic_notice": EPISTEMIC_PRIOR_NOTICE,
            }
            if card.get("mechanism_template") is not None:
                hit_obj["mechanism_template"] = card["mechanism_template"]
            scored.append((score, eid, hit_obj))

        scored.sort(key=lambda x: (-x[0], x[1]))
        hits = [item[2] for item in scored[:cap]]
        return {
            "index_digest": doc["digest"],
            "epistemic_notice": EPISTEMIC_PRIOR_NOTICE,
            "hits": hits,
            "truncated": len(scored) > cap,
        }


def import_card_to_case(
    store: Any,
    card: EpisodicCard,
    *,
    actor_id: str = "host-main",
) -> Dict[str, Any]:
    """Record an imported `EpisodicCard` prior onto the Case ledger (V4 & V3)."""
    card.validate()
    if store.ledger_format == LedgerFormat.V4 and store.v4 is not None:
        state = store.v4.append_event(
            {"type": "episodic_card_imported", "card": card.to_dict()},
            actor=ActorRole.LEAD.value,
            actor_id=actor_id,
        )
    else:
        assert store.v3 is not None
        store.v3.add_lead(
            f"[MIND_PALACE_PRIOR:{card.id}] {card.title}: {card.mechanism[:240]} ({EPISTEMIC_PRIOR_NOTICE})",
            source=actor_id,
        )
        state = store.load_state()
    return {
        "ok": True,
        "card_id": card.id,
        "epistemic_notice": EPISTEMIC_PRIOR_NOTICE,
        "revision": state.revision,
    }
