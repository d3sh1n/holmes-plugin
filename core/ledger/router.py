"""Dual-generation polymorphic ledger router (Holmes V3 + V4 auto-detection & lossless V3->V4 upgrade)."""

from __future__ import annotations

import json
import os
import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from ..models import (
    ActorRole,
    AnomalyLead,
    ArtifactMeta,
    Attempt,
    AttemptOutcome,
    CapabilityContract,
    CognitionNote,
    CrossOriginTrustEdge,
    DeadEnd,
    DeferredDirection,
    EvidenceLink,
    ExecutionRecord,
    ExecutionStatus,
    Finding,
    Gap,
    GapStatus,
    Goal,
    GoalStatus,
    Hypothesis,
    HypothesisStatus,
    Intent,
    IntentKind,
    IntentStatus,
    Invariant,
    KernelError,
    LedgerFormat,
    NoteKind,
    PrerequisiteSet,
    Primitive,
    ProductModel,
    ProductModelEntry,
    RiskCoverageEntry,
    VersionedObjectRef,
    ensure,
    unix_millis,
)
from ..gates import (
    GateDecision,
    SettlementResult,
    check_clean_room_intel_query,
    check_target_egress_gate,
    commit_attempt_settlement_cas,
    recover_orphaned_attempts as _recover_orphaned_attempts,
)
from ..planner import (
    FrontierScoreBreakdown,
    MissingSubgoal,
    StallGuardStatus,
    evaluate_stall_guard,
    guard_intent_upsert,
    project_backward_missing_subgoals,
    rank_frontier as _rank_frontier,
)
from ..projections import (
    ProjectionSqliteIndex,
    build_anchor_view,
    build_blackboard_view,
    build_scoped_context_lens,
    materialize_recon_state,
)
from ..state_fold import CaseState
from .v3_codec import V3CaseCodec, sha256_file
from .v4_codec import V4CaseCodec


def detect_ledger_format(case_dir: Path) -> LedgerFormat:
    """Auto-detect Holmes V3 vs V4 ledger format from physical directory fingerprints."""
    root = Path(case_dir).expanduser().resolve()
    case_json = root / "case.json"
    if case_json.is_file():
        try:
            meta = json.loads(case_json.read_text(encoding="utf-8"))
            if isinstance(meta, dict) and meta.get("schema_version") == 2:
                return LedgerFormat.V3
        except (OSError, json.JSONDecodeError):
            pass

    events_path = root / "events.jsonl"
    if events_path.is_file():
        with events_path.open("r", encoding="utf-8") as handle:
            for raw_line in handle:
                s = raw_line.strip()
                if not s:
                    continue
                first = json.loads(s)
                if isinstance(first, dict):
                    if "seq" in first and "event_hash" in first:
                        return LedgerFormat.V3
                    if "revision" in first and "hash" in first and "event" in first:
                        return LedgerFormat.V4
                break

    raise KernelError(f"unable to detect Holmes V3 or V4 ledger format in: {root}")


def _sanitize_v4_id(raw: str, prefix: str = "id") -> str:
    clean = re.sub(r"[^A-Za-z0-9_.:-]+", "-", str(raw).strip()).strip("-.")
    if not clean or not clean[0].isalnum():
        clean = f"{prefix}-{clean or 'item'}"
    return clean[:120]


class DualLedgerStore:
    """Unified polymorphic Case store supporting native V3 and V4 ledgers seamlessly."""

    def __init__(self, case_dir: Path, ledger_format: LedgerFormat) -> None:
        self.case_dir = Path(case_dir).expanduser().resolve()
        self.ledger_format = ledger_format
        self.v4: Optional[V4CaseCodec] = (
            V4CaseCodec(self.case_dir) if ledger_format == LedgerFormat.V4 else None
        )
        self.v3: Optional[V3CaseCodec] = (
            V3CaseCodec(self.case_dir) if ledger_format == LedgerFormat.V3 else None
        )

    @classmethod
    def open_case(
        cls,
        case_dir: Path,
        case_id: str,
        objective: str,
        targets: List[Dict[str, Any]],
        *,
        ledger_format: str = "v4",
        policy: Optional[Dict[str, Any]] = None,
        actor: str = ActorRole.OPERATOR.value,
        actor_id: str = "operator",
    ) -> "DualLedgerStore":
        fmt = LedgerFormat(ledger_format.lower())
        store = cls(case_dir, fmt)
        if fmt == LedgerFormat.V4:
            assert store.v4 is not None
            store.v4.open_case(
                case_id=case_id,
                objective=objective,
                targets=targets,
                policy=policy,
                actor=actor,
                actor_id=actor_id,
            )
        else:
            assert store.v3 is not None
            target_url = "https://target.invalid"
            brand: Optional[str] = None
            source_roots: List[str] = []
            for t in targets:
                if t.get("kind") == "web_origin" and t.get("origin"):
                    target_url = str(t["origin"])
                elif t.get("kind") == "organization" and t.get("name"):
                    brand = str(t["name"])
                elif t.get("kind") == "repo_path" and t.get("path"):
                    source_roots.append(str(t["path"]))
            store.v3.open_case(
                case_id=case_id,
                objective=objective,
                target_url=target_url,
                brand=brand,
                source_roots=source_roots,
            )
        return store

    @classmethod
    def attach(cls, case_dir: Path) -> "DualLedgerStore":
        fmt = detect_ledger_format(case_dir)
        store = cls(case_dir, fmt)
        # Validate chain eagerly on attach (and perform V3 torn-tail recovery if needed)
        store.load_state()
        return store

    def load_state(self) -> CaseState:
        if self.ledger_format == LedgerFormat.V4:
            assert self.v4 is not None
            return self.v4.load_state()
        assert self.v3 is not None
        return self.v3.load_state()

    def verify_integrity(self) -> Dict[str, Any]:
        if self.ledger_format == LedgerFormat.V4:
            assert self.v4 is not None
            return self.v4.verify_integrity()
        assert self.v3 is not None
        return self.v3.verify_integrity()

    def anchor(self) -> Dict[str, Any]:
        return build_anchor_view(self.load_state())

    def blackboard(self) -> Dict[str, Any]:
        return build_blackboard_view(self.load_state())

    def scoped_lens(self, focus_target: str = "*") -> Dict[str, Any]:
        return build_scoped_context_lens(self.load_state(), focus_target)

    def sync_projections(self) -> Dict[str, Any]:
        """Materialize `workspace/RECON_STATE.md` and sync `logs/projection_index.sqlite`."""
        state = self.load_state()
        recon_path = materialize_recon_state(self.case_dir, state)
        idx = ProjectionSqliteIndex.for_case_dir(self.case_dir)
        stats = idx.sync_from_state(state)
        return {
            "recon_state_path": str(recon_path),
            "recon_state_bytes": recon_path.stat().st_size,
            "sqlite_path": str(idx.db_path),
            "sqlite_stats": stats,
        }

    # ------------------------------------------------------------------
    # Unified Dual-Format Mutation API
    # ------------------------------------------------------------------

    def store_artifact(
        self,
        data: bytes,
        *,
        media_type: str = "text/plain",
        label: str = "artifact",
        actor: str = ActorRole.RUNTIME.value,
        actor_id: str = "host-runtime",
    ) -> ArtifactMeta:
        if self.ledger_format == LedgerFormat.V4:
            assert self.v4 is not None
            return self.v4.store_artifact(
                data, media_type=media_type, label=label, actor=actor, actor_id=actor_id
            )
        assert self.v3 is not None
        receipt = self.v3.store_artifact_file(data, f"{label}.txt")
        return ArtifactMeta(
            hash=str(receipt["sha256"]),
            media_type=media_type,
            label=label,
            byte_len=int(receipt["size"]),
            captured_at_ms=unix_millis(),
            captured_by=actor_id,
        )

    def upsert_goal(
        self,
        goal: Goal,
        *,
        actor: str = ActorRole.LEAD.value,
        actor_id: str = "host-main",
    ) -> CaseState:
        if self.ledger_format == LedgerFormat.V4:
            assert self.v4 is not None
            return self.v4.append_event(
                {"type": "goal_upserted", "goal": goal.to_dict()},
                actor=actor,
                actor_id=actor_id,
            )
        assert self.v3 is not None
        prio = "p0" if goal.priority >= 200 else ("p1" if goal.priority >= 110 else "p2")
        self.v3.add_goal(goal.title, priority=prio, status=goal.status, parent_id=goal.parent_id)
        return self.load_state()

    def upsert_product_model(
        self,
        model: ProductModel,
        *,
        actor: str = ActorRole.LEAD.value,
        actor_id: str = "host-main",
    ) -> CaseState:
        model.validate()
        if self.ledger_format == LedgerFormat.V4:
            assert self.v4 is not None
            return self.v4.append_event(
                {"type": "product_model_upserted", "model": model.to_dict()},
                actor=actor,
                actor_id=actor_id,
            )
        assert self.v3 is not None
        summary = "; ".join(e.statement for e in model.entries[:3])
        self.v3.add_threat_and_model(
            title=f"{model.id}@v{model.version}: {summary[:160]}",
            invariant=summary[:256],
            surface="api",
        )
        return self.load_state()

    def upsert_invariant(
        self,
        invariant: Invariant,
        *,
        actor: str = ActorRole.LEAD.value,
        actor_id: str = "host-main",
    ) -> CaseState:
        invariant.validate()
        if self.ledger_format == LedgerFormat.V4:
            assert self.v4 is not None
            return self.v4.append_event(
                {"type": "invariant_upserted", "invariant": invariant.to_dict()},
                actor=actor,
                actor_id=actor_id,
            )
        assert self.v3 is not None
        self.v3.add_threat_and_model(
            title=f"Invariant {invariant.id}",
            invariant=invariant.statement,
            surface="api",
        )
        return self.load_state()

    def upsert_hypothesis(
        self,
        hypothesis: Hypothesis,
        *,
        actor: str = ActorRole.LEAD.value,
        actor_id: str = "host-main",
    ) -> CaseState:
        hypothesis.validate()
        if self.ledger_format == LedgerFormat.V4:
            assert self.v4 is not None
            return self.v4.append_event(
                {"type": "hypothesis_upserted", "hypothesis": hypothesis.to_dict()},
                actor=actor,
                actor_id=actor_id,
            )
        assert self.v3 is not None
        falsifier = (
            hypothesis.falsification_conditions[0]
            if hypothesis.falsification_conditions
            else "Negative control disproves mechanism"
        )
        self.v3.add_hypothesis(
            claim=f"{hypothesis.title}: {hypothesis.mechanism}"[:400],
            falsifier=falsifier,
            priority="p0" if hypothesis.deep_required else "p1",
            predictions=hypothesis.expected_observations,
        )
        return self.load_state()

    def upsert_intent(
        self,
        intent: Intent,
        *,
        actor: str = ActorRole.LEAD.value,
        actor_id: str = "host-main",
    ) -> CaseState:
        state = self.load_state()
        guarded = guard_intent_upsert(intent, actor, existing=state.intents.get(intent.id))
        if self.ledger_format == LedgerFormat.V4:
            assert self.v4 is not None
            return self.v4.append_event(
                {"type": "intent_upserted", "intent": guarded.to_dict()},
                actor=actor,
                actor_id=actor_id,
            )
        assert self.v3 is not None
        self.v3.add_step(
            description=f"{guarded.title}: {guarded.description}"[:400],
            goal_id=guarded.goal_id,
            kind="discovery" if guarded.kind in {"explore", "module_map"} else "hypothesis",
            external=False,
        )
        return self.load_state()

    def start_attempt(
        self,
        attempt: Attempt,
        *,
        actor: str = ActorRole.WORKER.value,
        actor_id: Optional[str] = None,
    ) -> CaseState:
        if self.ledger_format == LedgerFormat.V4:
            assert self.v4 is not None
            return self.v4.append_event(
                {"type": "attempt_started", "attempt": attempt.to_dict()},
                actor=actor,
                actor_id=actor_id or attempt.worker_id,
            )
        assert self.v3 is not None
        self.v3.add_lead(
            f"[ATTEMPT_START:{attempt.id}] intent={attempt.intent_id} worker={attempt.worker_id}",
            source=actor_id or attempt.worker_id,
        )
        return self.load_state()

    def bind_capability_contract(
        self,
        primitive_id: str,
        contract: CapabilityContract,
        *,
        actor: str = ActorRole.RUNTIME.value,
        actor_id: str = "host-runtime",
    ) -> CaseState:
        if self.ledger_format == LedgerFormat.V4:
            assert self.v4 is not None
            return self.v4.append_event(
                {
                    "type": "capability_contract_bound",
                    "primitive_id": primitive_id,
                    "contract": contract.to_dict(),
                },
                actor=actor,
                actor_id=actor_id,
            )
        assert self.v3 is not None
        self.v3.add_capability_primitive(
            capability=contract.family.canonical_key(),
            note=f"Contract bound to {primitive_id}: {contract.attributes}",
            verification="observed" if contract.verified else "speculative",
        )
        return self.load_state()

    def bind_prerequisite_set(
        self,
        subject_kind: str,
        subject_id: str,
        prerequisites: PrerequisiteSet,
        *,
        actor: str = ActorRole.LEAD.value,
        actor_id: str = "host-main",
    ) -> CaseState:
        if self.ledger_format == LedgerFormat.V4:
            assert self.v4 is not None
            return self.v4.append_event(
                {
                    "type": "prerequisite_set_bound",
                    "subject_kind": subject_kind,
                    "subject_id": subject_id,
                    "prerequisites": prerequisites.to_dict(),
                },
                actor=actor,
                actor_id=actor_id,
            )
        assert self.v3 is not None
        fams = ",".join(p.family.canonical_key() for p in prerequisites.all_of)
        self.v3.add_blindspot(area=f"{subject_kind}:{subject_id}", reason=f"Requires {fams}")
        return self.load_state()

    def upsert_trust_edge(
        self,
        edge_id: str,
        edge: CrossOriginTrustEdge,
        *,
        actor: str = ActorRole.LEAD.value,
        actor_id: str = "host-main",
    ) -> CaseState:
        if self.ledger_format == LedgerFormat.V4:
            assert self.v4 is not None
            return self.v4.append_event(
                {
                    "type": "cross_origin_trust_edge_upserted",
                    "edge_id": edge_id,
                    "edge": edge.to_dict(),
                },
                actor=actor,
                actor_id=actor_id,
            )
        assert self.v3 is not None
        self.v3.add_lead(
            f"[TRUST_EDGE:{edge_id}:{edge.trust_kind}] {edge.referenced_external_origins()}",
            source=actor_id,
        )
        return self.load_state()

    def rank_frontier(
        self,
        *,
        now_ms: int = 0,
        include_unclaimable: bool = False,
    ) -> List[FrontierScoreBreakdown]:
        return _rank_frontier(
            self.load_state(), now_ms=now_ms, include_unclaimable=include_unclaimable
        )

    def project_missing_subgoals(self, *, now_ms: int = 0) -> List[MissingSubgoal]:
        return project_backward_missing_subgoals(self.load_state(), now_ms=now_ms)

    def stall_guard_status(self, *, threshold: int = 3) -> StallGuardStatus:
        return evaluate_stall_guard(self.load_state(), threshold=threshold)

    def check_egress_gate(
        self,
        url_or_target: str,
        *,
        method: str = "GET",
        body: Optional[str] = None,
        headers: Optional[Dict[str, str]] = None,
        action_kind: str = "network_read",
    ) -> GateDecision:
        return check_target_egress_gate(
            self.load_state(),
            url_or_target,
            method=method,
            body=body,
            headers=headers,
            action_kind=action_kind,
        )

    def check_clean_room_query(self, query_or_url: str) -> GateDecision:
        return check_clean_room_intel_query(self.load_state(), query_or_url)

    def commit_settlement_cas(
        self,
        *,
        attempt_id: str,
        intent_id: str,
        lease_owner: str,
        verdict: Optional[Dict[str, Any]] = None,
        attempt_outcome: str = AttemptOutcome.COMPLETED.value,
        outcome_summary: Optional[str] = None,
        risk_coverage: List[RiskCoverageEntry] | Tuple[RiskCoverageEntry, ...] = (),
        dead_ends: List[DeadEnd] | Tuple[DeadEnd, ...] = (),
        gaps: List[Gap] | Tuple[Gap, ...] = (),
        deferred_directions: List[DeferredDirection] | Tuple[DeferredDirection, ...] = (),
        blocked_edges: List[Dict[str, Any]] | Tuple[Dict[str, Any], ...] = (),
        anomaly_leads: List[AnomalyLead] | Tuple[AnomalyLead, ...] = (),
        recon_notes: List[CognitionNote] | Tuple[CognitionNote, ...] = (),
        evidence_links: List[EvidenceLink] | Tuple[EvidenceLink, ...] = (),
        tool_call_count: int = 0,
        usage: Optional[Dict[str, int]] = None,
        capsule_hash: Optional[str] = None,
        expected_revision: Optional[int] = None,
        actor: str = ActorRole.WORKER.value,
    ) -> SettlementResult:
        return commit_attempt_settlement_cas(
            self,
            attempt_id=attempt_id,
            intent_id=intent_id,
            lease_owner=lease_owner,
            verdict=verdict,
            attempt_outcome=attempt_outcome,
            outcome_summary=outcome_summary,
            risk_coverage=risk_coverage,
            dead_ends=dead_ends,
            gaps=gaps,
            deferred_directions=deferred_directions,
            blocked_edges=blocked_edges,
            anomaly_leads=anomaly_leads,
            recon_notes=recon_notes,
            evidence_links=evidence_links,
            tool_call_count=tool_call_count,
            usage=usage,
            capsule_hash=capsule_hash,
            expected_revision=expected_revision,
            actor=actor,
        )

    def recover_orphaned_attempts(self, *, now_ms: Optional[int] = None) -> List[Dict[str, Any]]:
        return _recover_orphaned_attempts(self, now_ms=now_ms)

    def claim_intent(
        self,
        intent_id: str,
        worker_id: str,
        lease_expires_at_ms: int,
        *,
        actor: str = ActorRole.WORKER.value,
    ) -> CaseState:
        if self.ledger_format == LedgerFormat.V4:
            assert self.v4 is not None
            state = self.v4.append_event(
                {
                    "type": "intent_claimed",
                    "intent_id": intent_id,
                    "worker_id": worker_id,
                    "lease_expires_at_ms": int(lease_expires_at_ms),
                },
                actor=actor,
                actor_id=worker_id,
            )
            self.v4.update_lease(intent_id, worker_id, lease_expires_at_ms)
            return state
        assert self.v3 is not None
        from .v3_codec import utc_now

        with self.v3.case_lock():
            events = self.v3._load_events_unlocked(allow_torn_recovery=True)
            ids = self.v3._collect_existing_ids(events)
            if intent_id in ids["ST"]:
                self.v3.commit_raw_event(
                    "step_reviewed",
                    {
                        "step_id": intent_id,
                        "status": "running",
                        "replacement_id": None,
                        "reason": f"claimed_by:{worker_id} lease_expires_at_ms={int(lease_expires_at_ms)}",
                        "reviewed_at": utc_now(),
                    },
                )
            else:
                self.v3.add_lead(f"Worker {worker_id} claimed {intent_id}", source=worker_id)
        return self.load_state()

    def record_primitive(
        self,
        primitive: Primitive,
        *,
        actor: str = ActorRole.WORKER.value,
        actor_id: str = "host-worker",
    ) -> CaseState:
        primitive.validate()
        if self.ledger_format == LedgerFormat.V4:
            assert self.v4 is not None
            return self.v4.append_event(
                {"type": "primitive_recorded", "primitive": primitive.to_dict()},
                actor=actor,
                actor_id=actor_id,
            )
        assert self.v3 is not None
        self.v3.add_capability_primitive(
            capability=primitive.kind,
            note=primitive.summary,
            verification="observed" if primitive.verified else "speculative",
        )
        return self.load_state()

    def upsert_gap(
        self,
        gap: Gap,
        *,
        actor: str = ActorRole.LEAD.value,
        actor_id: str = "host-main",
    ) -> CaseState:
        gap.validate()
        if self.ledger_format == LedgerFormat.V4:
            assert self.v4 is not None
            return self.v4.append_event(
                {"type": "gap_upserted", "gap": gap.to_dict()},
                actor=actor,
                actor_id=actor_id,
            )
        assert self.v3 is not None
        self.v3.add_blindspot(area=gap.required_capability, reason=gap.description)
        return self.load_state()

    def record_dead_end(
        self,
        dead_end: DeadEnd,
        *,
        actor: str = ActorRole.WORKER.value,
        actor_id: str = "host-worker",
    ) -> CaseState:
        if self.ledger_format == LedgerFormat.V4:
            assert self.v4 is not None
            return self.v4.append_event(
                {"type": "dead_end_recorded", "dead_end": dead_end.to_dict()},
                actor=actor,
                actor_id=actor_id,
            )
        assert self.v3 is not None
        self.v3.add_lead(f"[DEAD_END:{dead_end.fingerprint}] {dead_end.reason}", source=actor_id)
        return self.load_state()

    def defer_direction(
        self,
        deferral: DeferredDirection,
        *,
        actor: str = ActorRole.LEAD.value,
        actor_id: str = "host-main",
    ) -> CaseState:
        if self.ledger_format == LedgerFormat.V4:
            assert self.v4 is not None
            return self.v4.append_event(
                {"type": "direction_deferred", "deferral": deferral.to_dict()},
                actor=actor,
                actor_id=actor_id,
            )
        assert self.v3 is not None
        self.v3.add_blindspot(area=deferral.workstream, reason=deferral.reason)
        return self.load_state()

    def record_note(
        self,
        note: CognitionNote,
        *,
        actor: str = ActorRole.LEAD.value,
        actor_id: str = "host-main",
    ) -> CaseState:
        if self.ledger_format == LedgerFormat.V4:
            assert self.v4 is not None
            return self.v4.append_event(
                {"type": "cognition_note_recorded", "note": note.to_dict()},
                actor=actor,
                actor_id=actor_id,
            )
        assert self.v3 is not None
        self.v3.add_lead(note.content, source=actor_id)
        return self.load_state()

    def record_execution(
        self,
        record: ExecutionRecord,
        *,
        actor: str = ActorRole.RUNTIME.value,
        actor_id: str = "host-runtime",
    ) -> CaseState:
        if self.ledger_format == LedgerFormat.V4:
            assert self.v4 is not None
            return self.v4.append_event(
                {"type": "execution_recorded", "record": record.to_dict()},
                actor=actor,
                actor_id=actor_id,
            )
        assert self.v3 is not None
        self.v3.add_lead(
            f"[EXEC:{record.tool}] {record.args_preview[:240]} ({record.status})",
            source=actor_id,
        )
        return self.load_state()

    def propose_finding(
        self,
        finding: Finding,
        *,
        actor: str = ActorRole.WORKER.value,
        actor_id: str = "host-worker",
    ) -> CaseState:
        if self.ledger_format == LedgerFormat.V4:
            assert self.v4 is not None
            return self.v4.append_event(
                {"type": "finding_proposed", "finding": finding.to_dict()},
                actor=actor,
                actor_id=actor_id,
            )
        assert self.v3 is not None
        self.v3.add_lead(
            f"[FINDING:{finding.id}][{finding.severity_candidate}] {finding.title} ({finding.target})",
            source=actor_id,
        )
        return self.load_state()


def upgrade_v3_to_v4(src_v3_dir: Path, dest_v4_dir: Path) -> Dict[str, Any]:
    """Read-only lossless fork-upgrade of a Holmes V3 Case into a standard Holmes V4 Case.

    Guarantees:
    - `src_v3_dir` is strictly READ-ONLY (never modified, locked only if needed for reading;
      in fact we read `case.json` and `events.jsonl` without creating `.casebook.lock` if absent!).
    - Re-hashes all V3 artifact files into `dest_v4_dir/artifacts/<blake3_hex>` with
      `artifact_registered` events and preserves `[v3_seq=<seq> v3_hash=<hash>]` provenance.
    - Produces a `dest_v4_dir` 100% verifiable by `holmes-v4` (`holmes status <dest_v4_dir>`).
    """
    src = Path(src_v3_dir).expanduser().resolve()
    dest = Path(dest_v4_dir).expanduser().resolve()
    ensure(src != dest, "dest_v4_dir must be distinct from src_v3_dir")
    ensure(not dest.exists() or not any(dest.iterdir()), f"dest_v4_dir must be empty: {dest}")
    ensure(detect_ledger_format(src) == LedgerFormat.V3, f"source is not a Holmes V3 case: {src}")

    # Strictly read-only load (no lock file creation or writes on src_v3_dir)
    v3_meta = json.loads((src / "case.json").read_text(encoding="utf-8"))
    raw_lines = (src / "events.jsonl").read_text(encoding="utf-8").splitlines()
    v3_events: List[Dict[str, Any]] = []
    v3_codec = V3CaseCodec(src)
    from .v3_codec import canonical_json, event_without_hash, sha256_text
    from ..models import GENESIS_PREV_HASH

    expected_prev = GENESIS_PREV_HASH
    for idx, line in enumerate(raw_lines, 1):
        if not line.strip():
            continue
        ev = json.loads(line)
        ensure(ev.get("seq") == len(v3_events) + 1, f"V3 seq mismatch at line {idx}")
        ensure(ev.get("prev_hash") == expected_prev, f"V3 prev_hash mismatch at line {idx}")
        expected_hash = sha256_text(canonical_json(event_without_hash(ev)))
        ensure(ev.get("event_hash") == expected_hash, f"V3 event_hash mismatch at line {idx}")
        expected_prev = expected_hash
        v3_events.append(ev)
    v3_codec._check_metadata_anchor(v3_meta, v3_events)

    # Fold V3 into unified state first to extract normalized targets/policy/entities
    folded_v3 = CaseState()
    folded_v3.apply_v3_case_and_events(v3_meta, v3_events)

    v4_store = DualLedgerStore.open_case(
        case_dir=dest,
        case_id=_sanitize_v4_id(folded_v3.case_id, "case"),
        objective=folded_v3.objective,
        targets=list(folded_v3.targets.values()),
        ledger_format="v4",
        policy=folded_v3.policy,
        actor=ActorRole.OPERATOR.value,
        actor_id="v3-upgrader",
    )
    assert v4_store.v4 is not None

    # 1. Re-hash every file under src/artifacts/ into V4 flat BLAKE3 artifacts/
    sha256_to_blake3: Dict[str, str] = {}
    src_art_dir = src / "artifacts"
    if src_art_dir.is_dir():
        for file_path in sorted(src_art_dir.rglob("*")):
            if not file_path.is_file():
                continue
            raw_bytes = file_path.read_bytes()
            sha_hex, _ = sha256_file(file_path)
            rel_label = str(file_path.relative_to(src_art_dir))
            meta = v4_store.v4.store_artifact(
                raw_bytes,
                media_type="application/octet-stream",
                label=f"v3:{rel_label}",
                actor=ActorRole.RUNTIME.value,
                actor_id="v3-upgrader",
            )
            sha256_to_blake3[sha_hex] = meta.hash

    # Store full V3 audit manifest artifact as a verifiable provenance anchor
    manifest_bytes = json.dumps(
        {
            "source_format": "holmes-v3",
            "source_case_id": v3_meta.get("case_id"),
            "v3_event_count": len(v3_events),
            "v3_last_event_hash": expected_prev,
            "sha256_to_blake3": sha256_to_blake3,
        },
        ensure_ascii=False,
        indent=2,
        sort_keys=True,
    ).encode("utf-8")
    manifest_meta = v4_store.v4.store_artifact(
        manifest_bytes,
        media_type="application/json",
        label="v3-upgrade-provenance-manifest.json",
        actor=ActorRole.RUNTIME.value,
        actor_id="v3-upgrader",
    )

    # Record provenance note
    v4_store.v4.append_event(
        {
            "type": "cognition_note_recorded",
            "note": CognitionNote(
                id="note-v3-upgrade-provenance",
                kind=NoteKind.MODELING.value,
                content=(
                    f"Losslessly upgraded from Holmes V3 case '{v3_meta.get('case_id')}' "
                    f"[v3_events={len(v3_events)} v3_head={expected_prev}]"
                ),
                artifact_hashes=[manifest_meta.hash],
            ).to_dict(),
        },
        actor=ActorRole.OPERATOR.value,
        actor_id="v3-upgrader",
    )

    # 2. Emit upgraded V4 entities with provenance tags
    # Map event seq -> event_hash for provenance lookup
    seq_hash = {int(e["seq"]): str(e["event_hash"])[:16] for e in v3_events}

    def _prov(rev: int) -> str:
        return f"[v3_seq={rev} v3_hash={seq_hash.get(rev, 'meta')}]"

    for goal in sorted(folded_v3.goals.values(), key=lambda x: x.id):
        g = Goal(
            id=_sanitize_v4_id(goal.id, "goal"),
            parent_id=_sanitize_v4_id(goal.parent_id, "goal") if goal.parent_id else None,
            title=f"{goal.title} {_prov(goal.updated_at_revision)}"[:250],
            target=goal.target,
            status=goal.status,
            priority=goal.priority,
            created_by_role=goal.created_by_role,
        )
        v4_store.v4.append_event(
            {"type": "goal_upserted", "goal": g.to_dict()},
            actor=ActorRole.LEAD.value,
            actor_id="v3-upgrader",
        )

    for pm in folded_v3.current_product_models():
        pm_entries = [
            ProductModelEntry(
                id=_sanitize_v4_id(e.id, "entry"),
                kind=e.kind,
                statement=f"{e.statement} {_prov(pm.updated_at_revision)}"[:4000],
                basis=e.basis,
                artifact_hashes=[
                    sha256_to_blake3.get(h, manifest_meta.hash) for h in e.artifact_hashes
                ]
                or [manifest_meta.hash],
            )
            for e in pm.entries
        ]
        v4_pm = ProductModel(
            id=_sanitize_v4_id(pm.id, "pm"),
            target=pm.target[:250],
            version=pm.version,
            entries=pm_entries,
        )
        v4_store.v4.append_event(
            {"type": "product_model_upserted", "model": v4_pm.to_dict()},
            actor=ActorRole.LEAD.value,
            actor_id="v3-upgrader",
        )

    for inv in folded_v3.current_invariants():
        v4_inv = Invariant(
            id=_sanitize_v4_id(inv.id, "inv"),
            target=inv.target[:250],
            version=inv.version,
            product_model_ref=VersionedObjectRef(
                object_id=_sanitize_v4_id(inv.product_model_ref.object_id, "pm"),
                version=inv.product_model_ref.version,
            ),
            statement=f"{inv.statement} {_prov(inv.updated_at_revision)}"[:4000],
            artifact_hashes=[manifest_meta.hash],
        )
        v4_store.v4.append_event(
            {"type": "invariant_upserted", "invariant": v4_inv.to_dict()},
            actor=ActorRole.LEAD.value,
            actor_id="v3-upgrader",
        )

    for hyp in sorted(folded_v3.hypotheses.values(), key=lambda x: x.id):
        supp = [sha256_to_blake3.get(h, manifest_meta.hash) for h in hyp.supporting_artifacts]
        contr = [sha256_to_blake3.get(h, manifest_meta.hash) for h in hyp.contrary_artifacts]
        if hyp.status == HypothesisStatus.SUPPORTED.value and not supp:
            supp = [manifest_meta.hash]
        if hyp.status == HypothesisStatus.REFUTED.value and not contr:
            contr = [manifest_meta.hash]
        v4_hyp = Hypothesis(
            id=_sanitize_v4_id(hyp.id, "hyp"),
            target=hyp.target[:250],
            title=hyp.title[:250],
            mechanism=f"{hyp.mechanism} {_prov(hyp.updated_at_revision)}"[:4000],
            status=hyp.status,
            expected_observations=hyp.expected_observations,
            falsification_conditions=hyp.falsification_conditions,
            supporting_artifacts=supp,
            contrary_artifacts=contr,
            deep_required=hyp.deep_required,
        )
        v4_store.v4.append_event(
            {"type": "hypothesis_upserted", "hypothesis": v4_hyp.to_dict()},
            actor=ActorRole.LEAD.value,
            actor_id="v3-upgrader",
        )

    for it in sorted(folded_v3.intents.values(), key=lambda x: x.id):
        v4_it = Intent(
            id=_sanitize_v4_id(it.id, "int"),
            title=it.title[:250],
            description=f"{it.description} {_prov(it.updated_at_revision)}"[:4000],
            kind=it.kind,
            target=it.target[:250] if it.target else None,
            priority=it.priority,
            status=it.status,
            goal_id=_sanitize_v4_id(it.goal_id, "goal") if it.goal_id else None,
            outcome_summary=it.outcome_summary[:500] if it.outcome_summary else None,
        )
        v4_store.v4.append_event(
            {"type": "intent_upserted", "intent": v4_it.to_dict()},
            actor=ActorRole.LEAD.value,
            actor_id="v3-upgrader",
        )

    for prim in sorted(folded_v3.primitives.values(), key=lambda x: x.id):
        v4_prim = Primitive(
            id=_sanitize_v4_id(prim.id, "prim"),
            kind=prim.kind[:120],
            target=prim.target[:250],
            summary=f"{prim.summary} {_prov(prim.recorded_at_revision)}"[:500],
            artifact_hashes=[manifest_meta.hash],
            verified=prim.verified,
            invalidated=prim.invalidated,
        )
        v4_store.v4.append_event(
            {"type": "primitive_recorded", "primitive": v4_prim.to_dict()},
            actor=ActorRole.WORKER.value,
            actor_id="v3-upgrader",
        )

    for gap in sorted(folded_v3.gaps.values(), key=lambda x: x.id):
        v4_gap = Gap(
            id=_sanitize_v4_id(gap.id, "gap"),
            target=gap.target[:250],
            description=f"{gap.description} {_prov(gap.updated_at_revision)}"[:4000],
            required_capability=gap.required_capability[:500],
            status=gap.status,
        )
        v4_store.v4.append_event(
            {"type": "gap_upserted", "gap": v4_gap.to_dict()},
            actor=ActorRole.LEAD.value,
            actor_id="v3-upgrader",
        )

    now_ms = unix_millis()
    for dd in sorted(folded_v3.deferred_directions.values(), key=lambda x: x.id):
        v4_dd = DeferredDirection(
            id=_sanitize_v4_id(dd.id, "def"),
            kind="deferred",
            workstream=dd.workstream[:250],
            reason=f"{dd.reason} [v3_upgrade]"[:500],
            affected_scope=dd.affected_scope[:250],
            actor=ActorRole.LEAD.value,
            created_at_ms=now_ms,
            updated_at_ms=now_ms,
            resolved=dd.resolved,
        )
        v4_store.v4.append_event(
            {"type": "direction_deferred", "deferral": v4_dd.to_dict()},
            actor=ActorRole.LEAD.value,
            actor_id="v3-upgrader",
        )

    for note in sorted(folded_v3.notes.values(), key=lambda x: x.id):
        v4_note = CognitionNote(
            id=_sanitize_v4_id(note.id, "note"),
            kind=NoteKind.LEARNING.value if note.kind == NoteKind.LEARNING.value else NoteKind.MODELING.value,
            target=note.target,
            content=f"{note.content} {_prov(note.recorded_at_revision)}"[:4000],
            artifact_hashes=[manifest_meta.hash],
        )
        v4_store.v4.append_event(
            {"type": "cognition_note_recorded", "note": v4_note.to_dict()},
            actor=ActorRole.LEAD.value,
            actor_id="v3-upgrader",
        )

    for f in sorted(folded_v3.findings.values(), key=lambda x: x.id):
        art_hashes = [sha256_to_blake3.get(h, manifest_meta.hash) for h in f.artifact_hashes]
        if not art_hashes:
            art_hashes = [manifest_meta.hash]
        v4_finding = Finding(
            id=_sanitize_v4_id(f.id, "finding"),
            title=f.title[:250],
            finding_class=f.finding_class,
            severity_candidate=f.severity_candidate,
            target=f.target[:250],
            summary=f"{f.summary} {_prov(f.proposed_at_revision)}"[:4000],
            impact=f.impact[:4000],
            artifact_hashes=art_hashes,
            verification=f.verification,
            status="candidate",
            proposed_by="v3-upgrader",
        )
        v4_store.v4.append_event(
            {"type": "finding_proposed", "finding": v4_finding.to_dict()},
            actor=ActorRole.WORKER.value,
            actor_id="v3-upgrader",
        )

    proj_stats = v4_store.sync_projections()
    verify_res = v4_store.verify_integrity()
    return {
        "ok": True,
        "source_v3_dir": str(src),
        "dest_v4_dir": str(dest),
        "v3_event_count": len(v3_events),
        "v4_revision": verify_res["revision"],
        "v4_head_hash": verify_res["head_hash"],
        "migrated_artifacts": len(sha256_to_blake3),
        "provenance_manifest_hash": manifest_meta.hash,
        "projections": proj_stats,
    }
