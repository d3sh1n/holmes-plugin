"""Holmes V3 byte-compatible SHA-256 ledger codec (`case.json`, `.casebook.lock`, `events.jsonl`).

Exact parity with `holmes-pentest` (`2.x` -> `3.0-alpha.3` `runtime/event_store.py`):
- Lock file: `<case_dir>/.casebook.lock` (re-entrant thread + POSIX `fcntl.flock(LOCK_EX)`)
- Metadata file: `case.json` (`schema_version == 2`), anchored via `case_initialized.metadata_sha256`
- Hash chain: `SHA256(canonical_json({"seq", "type", "timestamp", "payload", "prev_hash"}))`
  where `canonical_json` uses `sort_keys=True, separators=(",", ":"), ensure_ascii=False`
- Crash recovery: `recover_torn_tail` strips an unterminated trailing line left by a mid-append
  crash under `.casebook.lock` and re-verifies the chain; complete corrupt lines stay hard errors
- Native V3 in-place writeback emits schema-valid V3 events (`G-xxxx`, `T-xxxx`, `H-xxxx`, `ST-xxxx`,
  `X-xxxx`, `E-xxxx`, `CP-xxxx`, `B-xxxx`, `L-xxxx`, `F-xxxx`, `RN-xxxx`) passing `casebook.py verify`.
"""

from __future__ import annotations

import contextlib
import copy
import datetime as dt
import hashlib
import json
import os
import re
import sys
import tempfile
import threading
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple
from urllib.parse import urlparse

try:
    import fcntl  # type: ignore
except ImportError:  # pragma: no cover
    fcntl = None

from ..models import (
    GENESIS_PREV_HASH,
    KernelError,
    RevisionConflictError,
    TamperDetectedError,
    ensure,
)
from ..state_fold import CaseState

V3_SCHEMA_VERSION = 2
_V3_CASE_ID_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,62}$")
_LOCK_HELD = threading.local()


def utc_now() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="microseconds")


def canonical_json(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def sha256_text(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def sha256_file(path: Path) -> Tuple[str, int]:
    h = hashlib.sha256()
    size = 0
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            h.update(chunk)
            size += len(chunk)
    return h.hexdigest(), size


def atomic_write_json(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(value, handle, ensure_ascii=False, indent=2, sort_keys=True)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(tmp_name, 0o600)
        os.replace(tmp_name, path)
    finally:
        if os.path.exists(tmp_name):
            os.unlink(tmp_name)


def event_without_hash(event: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "seq": event["seq"],
        "type": event["type"],
        "timestamp": event["timestamp"],
        "payload": event["payload"],
        "prev_hash": event["prev_hash"],
    }


def _next_v3_id(prefix: str, existing_ids: Iterable[str]) -> str:
    pat = re.compile(rf"^{re.escape(prefix)}-(\d+)$")
    max_num = 0
    for item_id in existing_ids:
        m = pat.match(str(item_id))
        if m:
            max_num = max(max_num, int(m.group(1)))
    return f"{prefix}-{max_num + 1:04d}"


class V3CaseCodec:
    """Persistent, locked, SHA-256 hash-chained Holmes V3 Casebook adapter."""

    def __init__(self, directory: Path) -> None:
        self.directory = Path(directory).expanduser().resolve()

    @property
    def case_json_path(self) -> Path:
        return self.directory / "case.json"

    @property
    def ledger_path(self) -> Path:
        return self.directory / "events.jsonl"

    @property
    def lock_path(self) -> Path:
        return self.directory / ".casebook.lock"

    @property
    def artifacts_dir(self) -> Path:
        return self.directory / "artifacts"

    @contextlib.contextmanager
    def case_lock(self) -> Iterable[None]:
        self.directory.mkdir(parents=True, exist_ok=True)
        held = getattr(_LOCK_HELD, "paths", None)
        if held is None:
            held = _LOCK_HELD.paths = {}
        key = str(self.lock_path)
        if held.get(key, 0):
            held[key] += 1
            try:
                yield
            finally:
                held[key] -= 1
            return
        with self.lock_path.open("a+", encoding="utf-8") as handle:
            if fcntl is not None:
                fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
            held[key] = 1
            try:
                yield
            finally:
                held.pop(key, None)
                if fcntl is not None:
                    fcntl.flock(handle.fileno(), fcntl.LOCK_UN)

    def load_case_meta(self) -> Dict[str, Any]:
        if not self.case_json_path.is_file():
            raise KernelError(f"V3 case not initialized: missing {self.case_json_path}")
        try:
            case = json.loads(self.case_json_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise KernelError(f"cannot read V3 case.json: {exc}") from exc
        if case.get("schema_version") != V3_SCHEMA_VERSION:
            raise KernelError(f"unsupported V3 schema_version: {case.get('schema_version')!r}")
        return case

    def recover_torn_tail(self) -> Dict[str, Any]:
        """Drop a trailing unterminated line left by a crashed V3 append under `.casebook.lock`."""
        with self.case_lock():
            raw = self.ledger_path.read_bytes()
            if not raw or raw.endswith(b"\n"):
                return {"removed_bytes": 0}
            keep = raw.rfind(b"\n") + 1
            prefix = raw[:keep]
            fd, tmp_name = tempfile.mkstemp(
                prefix=".events.recover.", dir=str(self.ledger_path.parent)
            )
            try:
                with os.fdopen(fd, "wb") as handle:
                    handle.write(prefix)
                    handle.flush()
                    os.fsync(handle.fileno())
                os.chmod(tmp_name, 0o600)
                os.replace(tmp_name, self.ledger_path)
            finally:
                if os.path.exists(tmp_name):
                    os.unlink(tmp_name)
            events = self._load_events_unlocked(allow_torn_recovery=False)
            print(
                f"warning: recovered a torn V3 event-log tail in {self.ledger_path}: "
                f"dropped {len(raw) - keep} unterminated bytes; surviving {len(events)} events verified",
                file=sys.stderr,
            )
            return {"removed_bytes": len(raw) - keep, "surviving_events": len(events)}

    def _load_events_unlocked(self, allow_torn_recovery: bool = True) -> List[Dict[str, Any]]:
        if not self.ledger_path.is_file():
            raise KernelError(f"missing V3 event log: {self.ledger_path}")
        raw = self.ledger_path.read_bytes()
        if raw and not raw.endswith(b"\n"):
            if not allow_torn_recovery:
                raise TamperDetectedError("V3 event log ended without newline terminator")
            self.recover_torn_tail()
            raw = self.ledger_path.read_bytes()
        events: List[Dict[str, Any]] = []
        expected_prev = GENESIS_PREV_HASH
        for line_num, raw_line in enumerate(raw.decode("utf-8").splitlines(), 1):
            if not raw_line.strip():
                continue
            try:
                ev = json.loads(raw_line)
            except json.JSONDecodeError as exc:
                raise TamperDetectedError(
                    f"invalid JSON at V3 events.jsonl:{line_num}: {exc}"
                ) from exc
            expected_seq = len(events) + 1
            if ev.get("seq") != expected_seq:
                raise TamperDetectedError(
                    f"V3 event sequence mismatch at line {line_num}: expected {expected_seq}"
                )
            if ev.get("prev_hash") != expected_prev:
                raise TamperDetectedError(f"V3 hash chain mismatch at event {expected_seq}")
            expected_hash = sha256_text(canonical_json(event_without_hash(ev)))
            if ev.get("event_hash") != expected_hash:
                raise TamperDetectedError(f"V3 event content hash mismatch at event {expected_seq}")
            expected_prev = expected_hash
            events.append(ev)
        return events

    def load_events(self, *, allow_torn_recovery: bool = True) -> List[Dict[str, Any]]:
        with self.case_lock():
            return self._load_events_unlocked(allow_torn_recovery=allow_torn_recovery)

    def load_state(self) -> CaseState:
        with self.case_lock():
            case_meta = self.load_case_meta()
            events = self._load_events_unlocked(allow_torn_recovery=True)
            self._check_metadata_anchor(case_meta, events)
            state = CaseState()
            state.apply_v3_case_and_events(case_meta, events)
            return state

    @staticmethod
    def _check_metadata_anchor(case_meta: Dict[str, Any], events: List[Dict[str, Any]]) -> None:
        meta_hash = sha256_text(canonical_json(case_meta))
        for ev in events:
            if ev.get("type") in {"case_initialized", "case_sealed"}:
                anchored = (ev.get("payload") or {}).get("metadata_sha256")
                if anchored != meta_hash:
                    raise TamperDetectedError("V3 case.json integrity mismatch with anchored metadata")

    def verify_integrity(self) -> Dict[str, Any]:
        with self.case_lock():
            case_meta = self.load_case_meta()
            events = self._load_events_unlocked(allow_torn_recovery=False)
            self._check_metadata_anchor(case_meta, events)
            last_hash = events[-1]["event_hash"] if events else GENESIS_PREV_HASH
            return {
                "ok": True,
                "format": "v3",
                "case_id": case_meta["case_id"],
                "revision": len(events),
                "head_hash": last_hash,
                "event_count": len(events),
            }

    def open_case(
        self,
        case_id: str,
        objective: str,
        target_url: str,
        *,
        brand: Optional[str] = None,
        mode: str = "black-box",
        engagement: str = "private-authorized",
        allow_hosts: Optional[List[str]] = None,
        deny_rules: Optional[List[str]] = None,
        source_roots: Optional[List[str]] = None,
    ) -> CaseState:
        slug = re.sub(r"[^a-z0-9-]+", "-", case_id.lower()).strip("-")[:63] or "case-v3"
        ensure(bool(_V3_CASE_ID_RE.fullmatch(slug)), f"invalid V3 case_id: {slug!r}")
        parsed = urlparse(target_url)
        ensure(
            parsed.scheme in {"http", "https"} and bool(parsed.hostname),
            f"V3 case requires an http(s) target URL, got: {target_url!r}",
        )
        allow = list(allow_hosts or [parsed.hostname.lower().rstrip(".")])
        case = {
            "schema_version": V3_SCHEMA_VERSION,
            "case_id": slug,
            "target": target_url,
            "brand": brand,
            "mode": mode,
            "engagement": engagement,
            "approval_mode": "always-approve" if engagement == "src-authorized" else "ask",
            "program": {
                "status": "not_applicable",
                "program_name": None,
                "policy_url": None,
                "policy_artifact": None,
                "out_of_scope_classes": [],
                "notes": [],
                "checked_at": utc_now(),
            },
            "scope": {
                "allow": allow,
                "deny": list(deny_rules or []),
                "allow_private": False,
            },
            "source_roots": list(source_roots or []),
            "constraints": [],
            "created_at": utc_now(),
        }
        self.directory.mkdir(parents=True, mode=0o700, exist_ok=True)
        atomic_write_json(self.case_json_path, case)
        self.ledger_path.write_text("", encoding="utf-8")
        os.chmod(self.ledger_path, 0o600)
        self.artifacts_dir.mkdir(mode=0o700, exist_ok=True)

        self.commit_raw_event(
            "case_initialized",
            {"metadata_sha256": sha256_text(canonical_json(case)), "created_at": utc_now()},
        )
        self.commit_raw_event(
            "goal_added",
            {
                "id": "G-0001",
                "statement": objective,
                "success_conditions": [
                    "Produce reproducible evidence-backed findings or disposition every authorized branch"
                ],
                "priority": "p0",
                "parent_id": None,
                "threat_ids": [],
                "fact_refs": ["CASE"],
                "status": "active",
                "replacement_id": None,
                "created_at": utc_now(),
            },
        )
        return self.load_state()

    def _collect_existing_ids(self, events: List[Dict[str, Any]]) -> Dict[str, List[str]]:
        buckets: Dict[str, List[str]] = {
            "G": [], "T": [], "H": [], "ST": [], "D": [], "X": [], "E": [],
            "CP": [], "B": [], "L": [], "F": [], "RN": [], "EX": [], "CC": [],
        }
        type_to_prefix = {
            "goal_added": "G",
            "threat_added": "T",
            "hypothesis_added": "H",
            "step_added": "ST",
            "decision_added": "D",
            "experiment_added": "X",
            "evidence_added": "E",
            "capability_primitive_added": "CP",
            "blindspot_added": "B",
            "lead_added": "L",
            "finding_added": "F",
            "reasoning_note_registered": "RN",
            "exchange_registered": "EX",
            "context_card_recorded": "CC",
        }
        for ev in events:
            pref = type_to_prefix.get(str(ev.get("type", "")))
            if pref:
                pid = (ev.get("payload") or {}).get("id")
                if pid:
                    buckets[pref].append(str(pid))
        return buckets

    def commit_raw_event(
        self,
        event_type: str,
        payload: Dict[str, Any],
        *,
        expected_revision: Optional[int] = None,
    ) -> Dict[str, Any]:
        with self.case_lock():
            self.load_case_meta()
            events = self._load_events_unlocked(allow_torn_recovery=True)
            if expected_revision is not None and len(events) != expected_revision:
                raise RevisionConflictError(expected_revision, len(events))
            base = {
                "seq": len(events) + 1,
                "type": event_type,
                "timestamp": utc_now(),
                "payload": payload,
                "prev_hash": events[-1]["event_hash"] if events else GENESIS_PREV_HASH,
            }
            ev = dict(base)
            ev["event_hash"] = sha256_text(canonical_json(base))
            with self.ledger_path.open("a", encoding="utf-8") as handle:
                handle.write(canonical_json(ev) + "\n")
                handle.flush()
                os.fsync(handle.fileno())
            return ev

    # ------------------------------------------------------------------
    # Schema-valid V3 In-Place Writeback Helpers (100% `casebook.py verify` compliant)
    # ------------------------------------------------------------------

    def store_artifact_file(self, data: bytes, filename: str) -> Dict[str, Any]:
        """Write an immutable file into `<v3_case>/artifacts/` and return V3 `file_receipt`."""
        self.artifacts_dir.mkdir(parents=True, mode=0o700, exist_ok=True)
        safe_name = re.sub(r"[^A-Za-z0-9_.-]+", "_", filename).strip("._") or "artifact.bin"
        digest = hashlib.sha256(data).hexdigest()
        dest = self.artifacts_dir / f"{digest[:12]}-{safe_name}"
        if not dest.exists():
            dest.write_bytes(data)
            os.chmod(dest, 0o600)
        file_hash, file_size = sha256_file(dest)
        return {
            "path": str(dest),
            "sha256": file_hash,
            "size": file_size,
            "captured_at": utc_now(),
        }

    def add_goal(
        self,
        statement: str,
        *,
        priority: str = "p1",
        status: str = "planned",
        parent_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        with self.case_lock():
            events = self._load_events_unlocked(allow_torn_recovery=True)
            ids = self._collect_existing_ids(events)
            gid = _next_v3_id("G", ids["G"])
            payload = {
                "id": gid,
                "statement": statement,
                "success_conditions": ["Verified with evidence or explicitly dispositioned"],
                "priority": priority if priority in {"p0", "p1", "p2"} else "p1",
                "parent_id": parent_id if parent_id in ids["G"] else None,
                "threat_ids": [],
                "fact_refs": ["CASE"],
                "status": "active" if status in {"active", "in_progress"} else "planned",
                "replacement_id": None,
                "created_at": utc_now(),
            }
            return self.commit_raw_event("goal_added", payload)

    def add_threat_and_model(
        self,
        title: str,
        invariant: str,
        *,
        surface: str = "api",
        priority: str = "p1",
    ) -> Dict[str, Any]:
        with self.case_lock():
            events = self._load_events_unlocked(allow_torn_recovery=True)
            ids = self._collect_existing_ids(events)
            tid = _next_v3_id("T", ids["T"])
            payload = {
                "id": tid,
                "title": title,
                "scenario": title,
                "invariant": invariant,
                "surface": surface if surface in {"page", "api", "admin", "batch", "callback", "recovery"} else "api",
                "priority": priority if priority in {"p0", "p1", "p2"} else "p1",
                "program_eligibility": "yes",
                "policy_ref": None,
                "created_at": utc_now(),
            }
            return self.commit_raw_event("threat_added", payload)

    def add_hypothesis(
        self,
        claim: str,
        falsifier: str,
        *,
        surface: str = "api",
        priority: str = "p1",
        threat_ids: Optional[List[str]] = None,
        predictions: Optional[List[str]] = None,
    ) -> Dict[str, Any]:
        with self.case_lock():
            events = self._load_events_unlocked(allow_torn_recovery=True)
            ids = self._collect_existing_ids(events)
            tids = [t for t in (threat_ids or []) if t in ids["T"]]
            if not tids:
                if ids["T"]:
                    tids = [ids["T"][-1]]
                else:
                    t_ev = self.add_threat_and_model(claim[:160], falsifier or claim[:160], surface=surface)
                    tids = [t_ev["payload"]["id"]]
                    events = self._load_events_unlocked(allow_torn_recovery=False)
                    ids = self._collect_existing_ids(events)
            hid = _next_v3_id("H", ids["H"])
            payload = {
                "id": hid,
                "claim": claim,
                "falsifier": falsifier or "Observed negative control contradicts mechanism",
                "priority": priority if priority in {"p0", "p1", "p2"} else "p1",
                "threat_ids": tids,
                "predictions": list(predictions or []),
                "premise_refs": [],
                "surface": surface if surface in {"page", "api", "admin", "batch", "callback", "recovery"} else "api",
                "policy_mode": "eligible",
                "created_at": utc_now(),
            }
            return self.commit_raw_event("hypothesis_added", payload)

    def add_step(
        self,
        description: str,
        *,
        goal_id: Optional[str] = None,
        kind: str = "discovery",
        external: bool = False,
        expected_observations: Optional[List[str]] = None,
        stop_conditions: Optional[List[str]] = None,
    ) -> Dict[str, Any]:
        with self.case_lock():
            events = self._load_events_unlocked(allow_torn_recovery=True)
            ids = self._collect_existing_ids(events)
            gid = goal_id if goal_id in ids["G"] else (ids["G"][-1] if ids["G"] else None)
            if gid is None:
                g_ev = self.add_goal(description[:160], status="active")
                gid = g_ev["payload"]["id"]
                events = self._load_events_unlocked(allow_torn_recovery=False)
                ids = self._collect_existing_ids(events)
            sid = _next_v3_id("ST", ids["ST"])
            v3_kind = kind if kind in {
                "context", "discovery", "model", "hypothesis", "experiment", "knowledge", "human", "wildcard"
            } else "discovery"
            payload = {
                "id": sid,
                "goal_id": gid,
                "description": description,
                "kind": v3_kind,
                "purpose": "surface_discovery" if external else "local_modeling",
                "purpose_inferred": False,
                "native_refs": [],
                "expected_observations": list(expected_observations or (["Observe response"] if external else [])),
                "stop_conditions": list(stop_conditions or (["Stop after single baseline check"] if external else [])),
                "external": bool(external),
                "risk": "low",
                "authorization_refs": [],
                "replacement_id": None,
                "created_at": utc_now(),
            }
            return self.commit_raw_event("step_added", payload)

    def add_lead(self, summary: str, *, source: str = "holmes-plugin", feature: Optional[str] = None) -> Dict[str, Any]:
        with self.case_lock():
            events = self._load_events_unlocked(allow_torn_recovery=True)
            ids = self._collect_existing_ids(events)
            lid = _next_v3_id("L", ids["L"])
            payload = {
                "id": lid,
                "summary": summary,
                "source": source,
                "feature": feature,
                "threat_id": None,
                "surface": "api",
                "primitive_capability": None,
                "severity_hint": None,
                "created_at": utc_now(),
            }
            return self.commit_raw_event("lead_added", payload)

    def add_capability_primitive(
        self,
        capability: str,
        *,
        note: Optional[str] = None,
        verification: str = "observed",
        source_refs: Optional[List[str]] = None,
    ) -> Dict[str, Any]:
        with self.case_lock():
            events = self._load_events_unlocked(allow_torn_recovery=True)
            ids = self._collect_existing_ids(events)
            refs = list(source_refs or [])
            if not refs:
                if ids["E"]:
                    refs = [ids["E"][-1]]
                elif ids["L"]:
                    refs = [ids["L"][-1]]
                else:
                    l_ev = self.add_lead(note or f"Observed capability {capability}")
                    refs = [l_ev["payload"]["id"]]
                    events = self._load_events_unlocked(allow_torn_recovery=False)
                    ids = self._collect_existing_ids(events)
            cpid = _next_v3_id("CP", ids["CP"])
            v = verification if verification in {"speculative", "observed", "derived"} else "observed"
            payload = {
                "id": cpid,
                "capability": capability.strip(),
                "source_refs": refs,
                "source_event_ids": None,
                "verification": v,
                "conditions": {"actor_ref": None, "build_ref": None, "requires": []},
                "validity": "current",
                "severity_hint": None,
                "derivation": "derived from holmes-plugin state" if v == "derived" else None,
                "note": note,
                "recorded_at": utc_now(),
            }
            return self.commit_raw_event("capability_primitive_added", payload)

    def add_blindspot(self, area: str, reason: str, *, status: str = "open") -> Dict[str, Any]:
        with self.case_lock():
            events = self._load_events_unlocked(allow_torn_recovery=True)
            ids = self._collect_existing_ids(events)
            bid = _next_v3_id("B", ids["B"])
            payload = {
                "id": bid,
                "area": area,
                "status": status,
                "reason": reason,
                "hypothesis_id": None,
                "threat_id": None,
                "created_at": utc_now(),
            }
            return self.commit_raw_event("blindspot_added", payload)

    def add_evidence(
        self,
        hypothesis_id: str,
        summary_text: str,
        *,
        relation: str = "supports",
        strength: str = "moderate",
        source: str = "holmes-plugin",
        kind: str = "observation",
        artifact_receipt: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        with self.case_lock():
            events = self._load_events_unlocked(allow_torn_recovery=True)
            ids = self._collect_existing_ids(events)
            ensure(hypothesis_id in ids["H"], f"unknown V3 hypothesis: {hypothesis_id}")
            eid = _next_v3_id("E", ids["E"])
            receipt_material = {
                "hypothesis_id": hypothesis_id,
                "experiment_id": None,
                "source": source,
                "summary": summary_text,
                "artifact": artifact_receipt,
                "execution": None,
                "kind": kind,
            }
            payload = {
                "id": eid,
                "hypothesis_id": hypothesis_id,
                "experiment_id": None,
                "relation": relation if relation in {"supports", "contradicts", "neutral"} else "neutral",
                "strength": strength if strength in {"weak", "moderate", "strong", "decisive"} else "moderate",
                "source": source,
                "summary": summary_text,
                "sensitivity": "public",
                "artifact": artifact_receipt,
                "execution": None,
                "kind": kind if kind in {"observation", "baseline", "impact", "falsifier"} else "observation",
                "content_sha256": sha256_text(canonical_json(receipt_material)),
                "captured_at": utc_now(),
            }
            return self.commit_raw_event("evidence_added", payload)
