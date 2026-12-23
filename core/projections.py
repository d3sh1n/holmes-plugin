"""Deterministic projections, bounded RECON_STATE.md renderer, and reconstructible SQLite WAL index.

Exact alignment with `holmes-v4`:
- `AnchorView`, `BlackboardView`, `ScopedContextLens` (`crates/holmes-kernel/src/projection/lens.rs`)
- `RECON_STATE.md` bounded to `<= 11,500` UTF-8 bytes (`crates/holmes-kernel/src/recon_memory.rs`)
- `<case_dir>/logs/projection_index.sqlite` at `PROJECTION_SQLITE_SCHEMA_VERSION = 2`
  (`crates/holmes-kernel/src/projection_sqlite.rs`), committed inside a single `IMMEDIATE`
  transaction and 100% reconstructible if deleted.
"""

from __future__ import annotations

import json
import os
import sqlite3
import stat
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .models import (
    FindingStatus,
    GapStatus,
    HypothesisStatus,
    IntentStatus,
    KernelError,
    NoteKind,
)
from .state_fold import CaseState

PROJECTION_SQLITE_FILENAME = "projection_index.sqlite"
PROJECTION_SQLITE_SCHEMA_VERSION = 2
MAX_MATERIALIZED_RECON_BYTES = 11_500
RECON_VIEW_WATERMARK_PREFIX = "<!-- holmes-recon-view:"


def clip_utf8_bytes(text: str, max_bytes: int) -> str:
    """Clip a Unicode string to `<= max_bytes` UTF-8 bytes without splitting code points."""
    raw = text.encode("utf-8")
    if len(raw) <= max_bytes:
        return text
    if max_bytes <= 0:
        return ""
    suffix = "\n... [truncated]"
    suffix_bytes = suffix.encode("utf-8")
    budget = max(0, max_bytes - len(suffix_bytes))
    cut = raw[:budget].decode("utf-8", errors="ignore")
    return cut + suffix if budget > 0 else raw[:max_bytes].decode("utf-8", errors="ignore")


def _targets_overlap(candidate: Optional[str], focus: str) -> bool:
    f = (focus or "").strip().lower().rstrip("/")
    if not f or f == "*":
        return True
    c = (candidate or "").strip().lower().rstrip("/")
    if not c or c == "*":
        return True
    return f in c or c in f


def build_anchor_view(state: CaseState) -> Dict[str, Any]:
    """Minimal session-resume anchor (`<= 350 tokens`)."""
    open_intents = sum(
        1
        for it in state.intents.values()
        if it.status in {IntentStatus.OPEN.value, IntentStatus.CLAIMED.value}
    )
    open_gaps = sum(1 for g in state.gaps.values() if g.status == GapStatus.OPEN.value)
    stale_refs = state.compute_stale_references()

    by_status: Dict[str, int] = {}
    for f in state.findings.values():
        by_status[f.status] = by_status.get(f.status, 0) + 1
    findings_summary = (
        f"total={len(state.findings)} "
        f"(candidate={by_status.get(FindingStatus.CANDIDATE.value, 0)}, "
        f"verified={by_status.get(FindingStatus.VERIFIED.value, 0)}, "
        f"signed={by_status.get(FindingStatus.SIGNED.value, 0)}, "
        f"rejected={by_status.get(FindingStatus.REJECTED.value, 0)})"
    )
    return {
        "case_id": state.case_id,
        "ledger_format": state.ledger_format.value,
        "objective": state.objective,
        "revision": state.revision,
        "head_hash": state.head_hash,
        "operational_state": state.operational_state,
        "targets": sorted(state.targets.keys()),
        "pending_approvals": len(state.pending_approvals),
        "pending_operator_actions": len(state.pending_operator_actions),
        "open_intents": open_intents,
        "open_gaps": open_gaps,
        "stale_references": len(stale_refs),
        "findings_summary": findings_summary,
    }


def build_blackboard_view(state: CaseState) -> Dict[str, Any]:
    """Compact global cognitive blackboard projection."""
    stale_refs = [s.to_dict() for s in state.compute_stale_references()[:30]]
    active_hyps = [
        h.to_dict()
        for h in sorted(state.hypotheses.values(), key=lambda x: x.id)
        if h.status not in {HypothesisStatus.REFUTED.value, HypothesisStatus.DEAD_END.value}
    ][:30]
    open_intents = [
        it.to_dict()
        for it in sorted(
            state.intents.values(), key=lambda x: (-x.priority, x.id)
        )
        if not IntentStatus(it.status).is_terminal()
    ][:40]
    return {
        "anchor": build_anchor_view(state),
        "goals": [g.to_dict() for g in sorted(state.goals.values(), key=lambda x: x.id)][:20],
        "product_models": [m.to_dict() for m in state.current_product_models()[:15]],
        "invariants": [i.to_dict() for i in state.current_invariants()[:30]],
        "assumptions": [a.to_dict() for a in state.current_assumptions()[:30]],
        "active_hypotheses": active_hyps,
        "open_intents": open_intents,
        "primitives": [
            p.to_dict() for p in sorted(state.primitives.values(), key=lambda x: x.id)
        ][:40],
        "open_gaps": [
            g.to_dict()
            for g in sorted(state.gaps.values(), key=lambda x: x.id)
            if g.status == GapStatus.OPEN.value
        ][:30],
        "dead_ends": [
            d.to_dict() for d in sorted(state.dead_ends.values(), key=lambda x: x.fingerprint)
        ][:40],
        "crystallized_tools": list(state.crystallized_tools.values())[:25],
        "operator_hints": [
            n.to_dict()
            for n in sorted(state.notes.values(), key=lambda x: x.id)
            if n.kind == NoteKind.OPERATOR_HINT.value
        ][:20],
        "stale_references": stale_refs,
    }


def build_scoped_context_lens(state: CaseState, focus_target: str = "*") -> Dict[str, Any]:
    """Target-scoped context projection for Workers & Subagents."""
    stale_refs = [s.to_dict() for s in state.compute_stale_references()]
    focus_origin = focus_target.strip().rstrip("/") if focus_target.startswith("http") else None

    return {
        "case_id": state.case_id,
        "objective": state.objective,
        "revision": state.revision,
        "focus_target": focus_target,
        "product_models": [
            m.to_dict()
            for m in state.current_product_models()
            if _targets_overlap(m.target, focus_target)
        ],
        "invariants": [
            i.to_dict()
            for i in state.current_invariants()
            if _targets_overlap(i.target, focus_target)
        ],
        "assumptions": [
            a.to_dict()
            for a in state.current_assumptions()
            if _targets_overlap(a.target, focus_target)
        ],
        "related_hypotheses": [
            h.to_dict()
            for h in sorted(state.hypotheses.values(), key=lambda x: x.id)
            if _targets_overlap(h.target, focus_target)
        ],
        "relevant_primitives": [
            p.to_dict()
            for p in sorted(state.primitives.values(), key=lambda x: x.id)
            if not p.invalidated and _targets_overlap(p.target, focus_target)
        ],
        "open_gaps": [
            g.to_dict()
            for g in sorted(state.gaps.values(), key=lambda x: x.id)
            if g.status == GapStatus.OPEN.value and _targets_overlap(g.target, focus_target)
        ],
        "dead_ends": [
            d.to_dict()
            for d in sorted(state.dead_ends.values(), key=lambda x: x.fingerprint)
            if _targets_overlap(d.target, focus_target)
        ],
        "available_tools": list(state.crystallized_tools.values()),
        "operator_hints": [
            n.to_dict()
            for n in sorted(state.notes.values(), key=lambda x: x.id)
            if n.kind == NoteKind.OPERATOR_HINT.value
        ],
        "stale_references": stale_refs,
        "goals": [
            g.to_dict()
            for g in sorted(state.goals.values(), key=lambda x: x.id)
            if _targets_overlap(g.target, focus_target)
        ],
        "typed_dataflow_slice": state.dataflow.slice_dict(focus_origin),
        "inflight_sibling_intents": [
            f"{it.id}: {it.title} ({it.claimed_by or 'claimed'})"
            for it in sorted(state.intents.values(), key=lambda x: x.id)
            if it.status == IntentStatus.CLAIMED.value
            and _targets_overlap(it.target, focus_target)
        ],
    }


def render_deferred_directions_section(state: CaseState) -> str:
    bullets: List[str] = []
    covered_intents = set()
    for dd in sorted(state.deferred_directions.values(), key=lambda x: x.id):
        if dd.resolved:
            continue
        covered_intents.update(dd.related_intent_ids)
        bullets.append(
            f"- **[{dd.kind}]** {dd.workstream} — 原因：{dd.reason}；影响范围：`{dd.affected_scope}`"
        )
    for it in sorted(state.intents.values(), key=lambda x: x.id):
        if it.status == IntentStatus.PARKED.value and it.id not in covered_intents:
            tgt = it.target or "global"
            reason = it.outcome_summary or "等待前置条件或操作员确认"
            bullets.append(f"- **[已泊车 Intent]** `{it.id}`（{it.title}） — 原因：{reason}；影响范围：`{tgt}`")
    if not bullets:
        return "### 被搁置方向\n- 当前无被搁置、降级或长期停摆的测试方向。"
    return "### 被搁置方向\n" + "\n".join(bullets[:12])


def render_recon_state_md(state: CaseState) -> str:
    """Render bounded `workspace/RECON_STATE.md` (`<= 11,500` UTF-8 bytes)."""
    watermark = (
        f"{RECON_VIEW_WATERMARK_PREFIX} case_id={state.case_id} "
        f"recon_rev={state.revision} head={state.head_hash[:16]} -->"
    )
    sections: List[str] = [
        watermark,
        f"# RECON_STATE — {state.case_id} (rev {state.revision} · {state.ledger_format.value})",
        "",
        f"**Objective**: {state.objective}",
        f"**Targets**: {', '.join(sorted(state.targets.keys())) or '(none)'}",
        "",
        "## 1. Operator & Pinned Notes",
    ]
    op_notes = [
        n for n in sorted(state.notes.values(), key=lambda x: x.id)
        if n.kind == NoteKind.OPERATOR_HINT.value
    ]
    if op_notes:
        for n in op_notes[:8]:
            sections.append(f"- `{n.id}`: {n.content}")
    else:
        sections.append("- (none)")

    sections.extend(["", "## 2. Architecture Contracts & Product Models"])
    models = state.current_product_models()
    if models:
        for m in models[:8]:
            entries_preview = "; ".join(f"[{e.kind}] {e.statement}" for e in m.entries[:4])
            sections.append(f"- `{m.id}@v{m.version}` ({m.target}): {entries_preview}")
    else:
        sections.append("- (no product models recorded yet)")

    sections.extend(["", "## 3. Verified Primitives, Gaps & Endpoints"])
    for p in sorted(state.primitives.values(), key=lambda x: x.id)[:10]:
        flag = "verified" if p.verified else "unverified"
        sections.append(f"- `[PRIM:{p.id}]` ({p.kind}, {flag}, {p.target}): {p.summary}")
    for g in sorted(state.gaps.values(), key=lambda x: x.id)[:10]:
        if g.status == GapStatus.OPEN.value:
            sections.append(f"- `[GAP:{g.id}]` (needs `{g.required_capability}` on {g.target}): {g.description}")
    if state.endpoints:
        sections.append(f"- Indexed endpoints: {len(state.endpoints)}")

    sections.extend(["", "## 4. Takeaways & Findings"])
    other_notes = [
        n for n in sorted(state.notes.values(), key=lambda x: x.recorded_at_revision, reverse=True)
        if n.kind != NoteKind.OPERATOR_HINT.value
    ]
    for n in other_notes[:12]:
        sections.append(f"- `{n.id}` ({n.kind}): {n.content}")
    for f in sorted(state.findings.values(), key=lambda x: x.id)[:10]:
        sections.append(f"- `[FINDING:{f.id}]` [{f.status}/{f.severity_candidate}] {f.title} ({f.target})")

    sections.extend(["", render_deferred_directions_section(state), ""])
    rendered = "\n".join(sections)
    return clip_utf8_bytes(rendered, MAX_MATERIALIZED_RECON_BYTES)


def materialize_recon_state(case_dir: Path, state: CaseState) -> Path:
    """Write bounded `workspace/RECON_STATE.md` (`0600`) inside `<case_dir>/workspace/`."""
    ws = Path(case_dir) / "workspace"
    ws.mkdir(parents=True, exist_ok=True)
    if stat.S_IMODE(os.lstat(ws).st_mode) & 0o077:
        os.chmod(ws, 0o700)
    out_path = ws / "RECON_STATE.md"
    content = render_recon_state_md(state)
    out_path.write_text(content, encoding="utf-8")
    os.chmod(out_path, 0o600)
    return out_path


# ---------------------------------------------------------------------------
# Reconstructible SQLite WAL Secondary Query Projection (schema_version = 2)
# ---------------------------------------------------------------------------

_DDL = """
PRAGMA journal_mode = WAL;
PRAGMA synchronous = NORMAL;
PRAGMA foreign_keys = ON;
PRAGMA busy_timeout = 2000;

CREATE TABLE IF NOT EXISTS meta (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    case_id TEXT NOT NULL,
    last_successful_revision INTEGER NOT NULL,
    head_hash TEXT NOT NULL,
    schema_version INTEGER NOT NULL DEFAULT 1
);

CREATE TABLE IF NOT EXISTS attempts (
    id TEXT PRIMARY KEY,
    intent_id TEXT NOT NULL,
    hypothesis_id TEXT,
    parent_attempt_id TEXT,
    worker_id TEXT NOT NULL,
    actor TEXT NOT NULL,
    model_route TEXT NOT NULL,
    status TEXT NOT NULL,
    outcome TEXT,
    started_at_ms INTEGER NOT NULL,
    finished_at_ms INTEGER,
    tool_call_count INTEGER NOT NULL,
    total_tokens INTEGER NOT NULL,
    attribution_confidence TEXT NOT NULL,
    updated_at_revision INTEGER NOT NULL,
    payload_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_attempts_intent
    ON attempts (intent_id, started_at_ms, id);

CREATE TABLE IF NOT EXISTS executions (
    id TEXT PRIMARY KEY,
    attempt_id TEXT,
    intent_id TEXT,
    actor TEXT NOT NULL,
    actor_id TEXT NOT NULL,
    tool TEXT NOT NULL,
    target TEXT,
    status TEXT NOT NULL,
    started_at_ms INTEGER NOT NULL,
    finished_at_ms INTEGER,
    payload_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_executions_attempt
    ON executions (attempt_id, started_at_ms, id);
CREATE INDEX IF NOT EXISTS idx_executions_intent
    ON executions (intent_id, started_at_ms, id);

CREATE TABLE IF NOT EXISTS endpoints (
    key TEXT PRIMARY KEY,
    origin TEXT NOT NULL,
    path_template TEXT NOT NULL,
    first_seen_revision INTEGER NOT NULL,
    last_seen_revision INTEGER NOT NULL,
    denied_attempts INTEGER NOT NULL,
    payload_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_endpoints_origin
    ON endpoints (origin, path_template);

CREATE TABLE IF NOT EXISTS evidence_links (
    seq INTEGER PRIMARY KEY,
    attempt_id TEXT NOT NULL,
    execution_id TEXT NOT NULL,
    artifact_hash TEXT NOT NULL,
    relation TEXT NOT NULL,
    subject_kind TEXT NOT NULL,
    subject_id TEXT NOT NULL,
    note TEXT,
    payload_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_evidence_subject
    ON evidence_links (subject_kind, subject_id, relation, artifact_hash);
CREATE INDEX IF NOT EXISTS idx_evidence_artifact
    ON evidence_links (artifact_hash, execution_id, relation);

CREATE TABLE IF NOT EXISTS findings (
    id TEXT PRIMARY KEY,
    title TEXT NOT NULL,
    class TEXT NOT NULL,
    severity TEXT NOT NULL,
    status TEXT NOT NULL,
    target TEXT NOT NULL,
    attempt_id TEXT,
    hypothesis_id TEXT,
    proposed_at_revision INTEGER NOT NULL,
    payload_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_findings_status
    ON findings (status, severity, id);

CREATE TABLE IF NOT EXISTS hypotheses (
    id TEXT PRIMARY KEY,
    target TEXT NOT NULL,
    title TEXT NOT NULL,
    status TEXT NOT NULL,
    deep_required INTEGER NOT NULL,
    updated_at_revision INTEGER NOT NULL,
    payload_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_hypotheses_deep_status
    ON hypotheses (deep_required, status, id);
"""


def _compact_json(obj: Any) -> str:
    return json.dumps(obj, ensure_ascii=False, separators=(",", ":"))


class ProjectionSqliteIndex:
    """Reconstructible SQLite secondary index matching `holmes-v4` `projection_index.sqlite`."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = Path(db_path).expanduser().resolve()

    @classmethod
    def for_case_dir(cls, case_dir: Path) -> "ProjectionSqliteIndex":
        return cls(Path(case_dir) / "logs" / PROJECTION_SQLITE_FILENAME)

    def _open_conn(self) -> sqlite3.Connection:
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        if stat.S_IMODE(os.lstat(self.db_path.parent).st_mode) & 0o077:
            os.chmod(self.db_path.parent, 0o700)
        if self.db_path.exists():
            st = os.lstat(self.db_path)
            if not stat.S_ISREG(st.st_mode):
                raise KernelError(f"projection_index.sqlite must not be a symlink: {self.db_path}")
        conn = sqlite3.connect(str(self.db_path), isolation_level=None)
        conn.executescript(_DDL)
        os.chmod(self.db_path, 0o600)
        for suffix in ("-wal", "-shm"):
            sidecar = Path(f"{self.db_path}{suffix}")
            if sidecar.is_file() and (stat.S_IMODE(os.lstat(sidecar).st_mode) & 0o077):
                os.chmod(sidecar, 0o600)
        return conn

    def sync_from_state(self, state: CaseState) -> Dict[str, Any]:
        """Atomically rebuild/sync all 6 tables and watermark inside one IMMEDIATE transaction."""
        conn = self._open_conn()
        try:
            conn.execute("BEGIN IMMEDIATE")
            try:
                cur_meta = conn.execute(
                    "SELECT case_id, last_successful_revision, head_hash, schema_version FROM meta WHERE id = 1"
                ).fetchone()
                if (
                    cur_meta is not None
                    and cur_meta[0] == state.case_id
                    and int(cur_meta[1]) == state.revision
                    and cur_meta[2] == state.head_hash
                    and int(cur_meta[3]) == PROJECTION_SQLITE_SCHEMA_VERSION
                ):
                    conn.execute("COMMIT")
                    return {
                        "revision": state.revision,
                        "head_hash": state.head_hash,
                        "full_rebuild": False,
                        "counts": self._counts(conn),
                    }

                for tbl in (
                    "attempts",
                    "executions",
                    "endpoints",
                    "evidence_links",
                    "findings",
                    "hypotheses",
                ):
                    conn.execute(f"DELETE FROM {tbl}")

                for att in state.attempts.values():
                    conn.execute(
                        """
                        INSERT OR REPLACE INTO attempts (
                            id, intent_id, hypothesis_id, parent_attempt_id, worker_id,
                            actor, model_route, status, outcome, started_at_ms, finished_at_ms,
                            tool_call_count, total_tokens, attribution_confidence,
                            updated_at_revision, payload_json
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            att.id,
                            att.intent_id,
                            att.hypothesis_id,
                            att.parent_attempt_id,
                            att.worker_id,
                            att.actor,
                            att.model_route,
                            att.status,
                            att.outcome,
                            int(att.started_at_ms),
                            int(att.finished_at_ms) if att.finished_at_ms is not None else None,
                            int(att.tool_call_count),
                            int(att.tokens_used.get("total_tokens", 0)),
                            att.attribution_confidence,
                            int(att.updated_at_revision),
                            _compact_json(att.to_dict()),
                        ),
                    )

                for ex in state.executions.values():
                    conn.execute(
                        """
                        INSERT OR REPLACE INTO executions (
                            id, attempt_id, intent_id, actor, actor_id, tool, target,
                            status, started_at_ms, finished_at_ms, payload_json
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            ex.id,
                            ex.attempt_id,
                            ex.intent_id,
                            ex.actor,
                            ex.actor_id,
                            ex.tool,
                            ex.target,
                            ex.status,
                            int(ex.started_at_ms),
                            int(ex.finished_at_ms) if ex.finished_at_ms is not None else None,
                            _compact_json(ex.to_dict()),
                        ),
                    )

                for ep in state.endpoints.values():
                    conn.execute(
                        """
                        INSERT OR REPLACE INTO endpoints (
                            key, origin, path_template, first_seen_revision,
                            last_seen_revision, denied_attempts, payload_json
                        ) VALUES (?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            ep["key"],
                            ep["origin"],
                            ep["path_template"],
                            int(ep.get("first_seen_revision", 0)),
                            int(ep.get("last_seen_revision", 0)),
                            int(ep.get("denied_attempts", 0)),
                            _compact_json(ep),
                        ),
                    )

                for idx, link in enumerate(state.evidence_links, 1):
                    subj = link.subject or {}
                    subj_kind = str(subj.get("kind", "unknown"))
                    subj_id = str(subj.get("id") or subj.get("key") or "")
                    conn.execute(
                        """
                        INSERT OR REPLACE INTO evidence_links (
                            seq, attempt_id, execution_id, artifact_hash, relation,
                            subject_kind, subject_id, note, payload_json
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            idx,
                            link.attempt_id,
                            link.execution_id,
                            link.artifact_hash,
                            link.relation,
                            subj_kind,
                            subj_id,
                            link.note,
                            _compact_json(link.to_dict()),
                        ),
                    )

                for f in state.findings.values():
                    conn.execute(
                        """
                        INSERT OR REPLACE INTO findings (
                            id, title, class, severity, status, target,
                            attempt_id, hypothesis_id, proposed_at_revision, payload_json
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            f.id,
                            f.title,
                            f.finding_class,
                            f.severity_candidate,
                            f.status,
                            f.target,
                            f.attempt_id,
                            f.hypothesis_id,
                            int(f.proposed_at_revision),
                            _compact_json(f.to_dict()),
                        ),
                    )

                for h in state.hypotheses.values():
                    conn.execute(
                        """
                        INSERT OR REPLACE INTO hypotheses (
                            id, target, title, status, deep_required,
                            updated_at_revision, payload_json
                        ) VALUES (?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            h.id,
                            h.target,
                            h.title,
                            h.status,
                            1 if h.deep_required else 0,
                            int(h.updated_at_revision),
                            _compact_json(h.to_dict()),
                        ),
                    )

                conn.execute(
                    """
                    INSERT OR REPLACE INTO meta (
                        id, case_id, last_successful_revision, head_hash, schema_version
                    ) VALUES (1, ?, ?, ?, ?)
                    """,
                    (
                        state.case_id,
                        int(state.revision),
                        state.head_hash,
                        PROJECTION_SQLITE_SCHEMA_VERSION,
                    ),
                )
                conn.execute("COMMIT")
                return {
                    "revision": state.revision,
                    "head_hash": state.head_hash,
                    "full_rebuild": True,
                    "counts": self._counts(conn),
                }
            except Exception:
                conn.execute("ROLLBACK")
                raise
        finally:
            conn.close()

    @staticmethod
    def _counts(conn: sqlite3.Connection) -> Dict[str, int]:
        out: Dict[str, int] = {}
        for tbl in (
            "attempts",
            "executions",
            "endpoints",
            "evidence_links",
            "findings",
            "hypotheses",
        ):
            row = conn.execute(f"SELECT COUNT(*) FROM {tbl}").fetchone()
            out[tbl] = int(row[0]) if row else 0
        return out

    def read_meta_and_counts(self) -> Tuple[Optional[Tuple[str, int, str, int]], Dict[str, int]]:
        conn = self._open_conn()
        try:
            meta = conn.execute(
                "SELECT case_id, last_successful_revision, head_hash, schema_version FROM meta WHERE id = 1"
            ).fetchone()
            return meta, self._counts(conn)
        finally:
            conn.close()
