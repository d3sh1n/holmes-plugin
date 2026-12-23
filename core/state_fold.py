"""Unified 4th-generation deterministic `CaseState` reducer for Holmes V3 & V4 ledgers.

Both Holmes V4 (`LedgerFormat.V4`) and Holmes V3 (`LedgerFormat.V3`) event streams
fold cleanly into the single 4th-generation `CaseState` structure so upstream
planners, truth gates, projections, and micro-lenses share one codebase with zero
divergence.
"""

from __future__ import annotations

import copy
import threading
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

from .models import (
    ActorRole,
    AnomalyLead,
    ArtifactMeta,
    Attempt,
    AttemptOutcome,
    AttemptStatus,
    AttributionConfidence,
    CapabilityContract,
    CapabilityFamily,
    CapabilityVerificationStage,
    CaseExecutionPhase,
    CaseOperationalState,
    CognitionNote,
    CognitiveBasis,
    CoverageEvidenceLevel,
    CrossOriginTrustEdge,
    DeadEnd,
    DeferredDirection,
    EndpointSignal,
    EvidenceLink,
    EvidenceRelation,
    ExecutionRecord,
    ExecutionStatus,
    Finding,
    FindingClass,
    FindingStatus,
    GENESIS_PREV_HASH,
    Gap,
    GapStatus,
    Goal,
    GoalStatus,
    Hypothesis,
    HypothesisStatus,
    ImplementationAssumption,
    Intent,
    IntentKind,
    IntentStatus,
    Invariant,
    KernelError,
    LedgerFormat,
    NoteKind,
    ParameterDataflowGraph,
    PrerequisiteSet,
    Primitive,
    ProductModel,
    ProductModelEntry,
    ProductModelEntryKind,
    RiskCoverageOutcome,
    SeverityCandidate,
    StaleReference,
    VersionedObjectRef,
    WorkflowStateGraph,
    capability_matches,
    contract_satisfies_predicate,
    default_boundary_policy,
    ensure,
    normalize_origin_str,
    origin_authorized_by_case_targets,
    target_spec_canonical_key,
)


@dataclass
class CaseState:
    """Deterministic folded cognitive & operational state of a Case (V3 or V4)."""

    initialized: bool = False
    ledger_format: LedgerFormat = LedgerFormat.V4
    case_id: str = ""
    objective: str = ""
    revision: int = 0
    head_hash: str = GENESIS_PREV_HASH
    operational_state: str = CaseOperationalState.ACTIVE.value
    execution_phase: str = CaseExecutionPhase.ACTIVE.value

    targets: Dict[str, Dict[str, Any]] = field(default_factory=dict)
    focus_targets: List[str] = field(default_factory=list)
    policy: Dict[str, Any] = field(default_factory=default_boundary_policy)
    program_id: Optional[str] = None
    program_name: Optional[str] = None

    artifacts: Dict[str, ArtifactMeta] = field(default_factory=dict)
    executions: Dict[str, ExecutionRecord] = field(default_factory=dict)
    endpoints: Dict[str, Dict[str, Any]] = field(default_factory=dict)
    attempts: Dict[str, Attempt] = field(default_factory=dict)
    evidence_links: List[EvidenceLink] = field(default_factory=list)

    goals: Dict[str, Goal] = field(default_factory=dict)
    product_models: Dict[str, Dict[int, ProductModel]] = field(default_factory=dict)
    product_model_heads: Dict[str, int] = field(default_factory=dict)
    invariants: Dict[str, Dict[int, Invariant]] = field(default_factory=dict)
    invariant_heads: Dict[str, int] = field(default_factory=dict)
    assumptions: Dict[str, Dict[int, ImplementationAssumption]] = field(default_factory=dict)
    assumption_heads: Dict[str, int] = field(default_factory=dict)

    hypotheses: Dict[str, Hypothesis] = field(default_factory=dict)
    intents: Dict[str, Intent] = field(default_factory=dict)
    primitives: Dict[str, Primitive] = field(default_factory=dict)
    gaps: Dict[str, Gap] = field(default_factory=dict)
    dead_ends: Dict[str, DeadEnd] = field(default_factory=dict)
    blocked_edges: Dict[str, Dict[str, Any]] = field(default_factory=dict)
    anomaly_leads: Dict[str, AnomalyLead] = field(default_factory=dict)
    notes: Dict[str, CognitionNote] = field(default_factory=dict)
    deferred_directions: Dict[str, DeferredDirection] = field(default_factory=dict)

    risk_coverage: Dict[str, Dict[str, Any]] = field(default_factory=dict)
    findings: Dict[str, Finding] = field(default_factory=dict)
    finding_preflight_receipts: Dict[str, List[Dict[str, Any]]] = field(default_factory=dict)
    discovered_assets: Dict[str, Dict[str, Any]] = field(default_factory=dict)
    crystallized_tools: Dict[str, Dict[str, Any]] = field(default_factory=dict)
    pending_approvals: Dict[str, Dict[str, Any]] = field(default_factory=dict)
    pending_operator_actions: Dict[str, Dict[str, Any]] = field(default_factory=dict)

    origin_baselines: Dict[str, Dict[str, Any]] = field(default_factory=dict)
    origin_envelope_calibrations: Dict[str, Dict[str, Any]] = field(default_factory=dict)
    dataflow: ParameterDataflowGraph = field(default_factory=ParameterDataflowGraph)
    workflow_graphs: Dict[str, WorkflowStateGraph] = field(default_factory=dict)
    capability_contracts: Dict[str, CapabilityContract] = field(default_factory=dict)
    trust_edges: Dict[str, CrossOriginTrustEdge] = field(default_factory=dict)
    gap_prerequisites: Dict[str, PrerequisiteSet] = field(default_factory=dict)
    blocked_edge_prerequisites: Dict[str, PrerequisiteSet] = field(default_factory=dict)
    obs_by_artifact: Dict[str, Dict[str, Any]] = field(default_factory=dict)
    method_wire_index: Dict[Tuple[str, str], List[Dict[str, Any]]] = field(default_factory=dict)
    outer_gate_classes: Dict[str, Set[str]] = field(default_factory=dict)
    credential_epoch: int = 0
    attempt_start_revisions: Dict[str, int] = field(default_factory=dict)
    attempt_history: List[Dict[str, Any]] = field(default_factory=list)
    verified_capability_revisions: List[int] = field(default_factory=list)
    coverage_progress_revisions: List[int] = field(default_factory=list)
    refuted_hypothesis_revisions: List[int] = field(default_factory=list)
    finding_verified_revisions: List[int] = field(default_factory=list)
    mind_palace_dir: Optional[str] = None
    differential_experiments: Dict[str, Dict[str, Any]] = field(default_factory=dict)
    imported_episodic_cards: List[Dict[str, Any]] = field(default_factory=list)
    intel_tainted: bool = False

    # Preserved unknown/platform-specific events for forward-compatible replay transparency
    passthrough_event_count: int = 0
    v3_metadata: Optional[Dict[str, Any]] = None

    def current_product_models(self) -> List[ProductModel]:
        out: List[ProductModel] = []
        for mid in sorted(self.product_model_heads):
            ver = self.product_model_heads[mid]
            m = self.product_models.get(mid, {}).get(ver)
            if m is not None:
                out.append(m)
        return out

    def current_invariants(self) -> List[Invariant]:
        out: List[Invariant] = []
        for iid in sorted(self.invariant_heads):
            ver = self.invariant_heads[iid]
            inv = self.invariants.get(iid, {}).get(ver)
            if inv is not None:
                out.append(inv)
        return out

    def current_assumptions(self) -> List[ImplementationAssumption]:
        out: List[ImplementationAssumption] = []
        for aid in sorted(self.assumption_heads):
            ver = self.assumption_heads[aid]
            asm = self.assumptions.get(aid, {}).get(ver)
            if asm is not None:
                out.append(asm)
        return out

    def compute_stale_references(self) -> List[StaleReference]:
        """Detect every downstream object anchored to an older upstream version."""
        stale: List[StaleReference] = []

        for inv in self.current_invariants():
            ref = inv.product_model_ref
            cur_ver = self.product_model_heads.get(ref.object_id)
            if cur_ver is not None and cur_ver > ref.version:
                stale.append(
                    StaleReference(
                        owner_kind="invariant",
                        owner_id=inv.id,
                        referenced_kind="product_model",
                        referenced_id=ref.object_id,
                        referenced_version=ref.version,
                        current_version=cur_ver,
                    )
                )

        for asm in self.current_assumptions():
            ref = asm.invariant_ref
            cur_ver = self.invariant_heads.get(ref.object_id)
            if cur_ver is not None and cur_ver > ref.version:
                stale.append(
                    StaleReference(
                        owner_kind="assumption",
                        owner_id=asm.id,
                        referenced_kind="invariant",
                        referenced_id=ref.object_id,
                        referenced_version=ref.version,
                        current_version=cur_ver,
                    )
                )

        for hid in sorted(self.hypotheses):
            hyp = self.hypotheses[hid]
            if hyp.product_model_ref is not None:
                ref = hyp.product_model_ref
                cur_ver = self.product_model_heads.get(ref.object_id)
                if cur_ver is not None and cur_ver > ref.version:
                    stale.append(
                        StaleReference(
                            owner_kind="hypothesis",
                            owner_id=hyp.id,
                            referenced_kind="product_model",
                            referenced_id=ref.object_id,
                            referenced_version=ref.version,
                            current_version=cur_ver,
                        )
                    )
            if hyp.invariant_ref is not None:
                ref = hyp.invariant_ref
                cur_ver = self.invariant_heads.get(ref.object_id)
                if cur_ver is not None and cur_ver > ref.version:
                    stale.append(
                        StaleReference(
                            owner_kind="hypothesis",
                            owner_id=hyp.id,
                            referenced_kind="invariant",
                            referenced_id=ref.object_id,
                            referenced_version=ref.version,
                            current_version=cur_ver,
                        )
                    )
            if hyp.assumption_ref is not None:
                ref = hyp.assumption_ref
                cur_ver = self.assumption_heads.get(ref.object_id)
                if cur_ver is not None and cur_ver > ref.version:
                    stale.append(
                        StaleReference(
                            owner_kind="hypothesis",
                            owner_id=hyp.id,
                            referenced_kind="assumption",
                            referenced_id=ref.object_id,
                            referenced_version=ref.version,
                            current_version=cur_ver,
                        )
                    )
        return stale

    def _record_endpoint_obs(self, obs: Dict[str, Any], revision: int) -> None:
        origin = str(obs.get("origin", "")).rstrip("/")
        path_tpl = str(obs.get("path_template") or obs.get("path") or "/")
        if not origin:
            return
        key = f"{origin}{path_tpl}"
        node = self.endpoints.get(key)
        if node is None:
            node = {
                "key": key,
                "origin": origin,
                "path_template": path_tpl,
                "first_seen_revision": revision,
                "last_seen_revision": revision,
                "denied_attempts": 0,
                "methods": {},
            }
            self.endpoints[key] = node
        node["last_seen_revision"] = revision
        if obs.get("signal") == EndpointSignal.DENIED.value:
            node["denied_attempts"] = int(node.get("denied_attempts", 0)) + 1
        method = str(obs.get("method", "*")).upper()
        role = str(obs.get("role", "anon"))
        vector = str(obs.get("vector", ""))
        m_bucket = node["methods"].setdefault(method, {})
        v_bucket = m_bucket.setdefault(vector, {})
        hdr_names = sorted(
            {
                str(h).lower()
                for h in (obs.get("req_header_names") or obs.get("req_headers_present") or [])
            }
        )
        v_bucket[role] = {
            "status": obs.get("status"),
            "signal": obs.get("signal"),
            "on_wire": bool(obs.get("on_wire", False)),
            "artifact_hash": obs.get("artifact_hash"),
            "last_seen_revision": revision,
            "business_code": obs.get("business_code"),
            "envelope_verdict": obs.get("envelope_verdict"),
            "calibration_source": obs.get("calibration_source"),
            "req_header_names": hdr_names,
            "req_headers_present": hdr_names,
            "req_body_keys": sorted({str(k) for k in (obs.get("req_body_keys") or [])}),
        }
        rich_obs = {
            "surface_key": key,
            "origin": origin,
            "path_template": path_tpl,
            "path": str(obs.get("path") or path_tpl),
            "method": method,
            "role": role,
            "vector": vector,
            "status": obs.get("status"),
            "signal": obs.get("signal"),
            "on_wire": bool(obs.get("on_wire", False)),
            "artifact_hash": obs.get("artifact_hash"),
            "business_code": obs.get("business_code"),
            "envelope_verdict": obs.get("envelope_verdict"),
            "calibration_source": obs.get("calibration_source"),
            "req_header_names": hdr_names,
            "req_headers_present": hdr_names,
            "req_body_keys": sorted({str(k) for k in (obs.get("req_body_keys") or [])}),
            "body_len": obs.get("body_len"),
            "revision": revision,
        }
        art_hash = obs.get("artifact_hash")
        if isinstance(art_hash, str) and art_hash:
            self.obs_by_artifact[art_hash] = rich_obs
        if rich_obs["on_wire"]:
            self.method_wire_index.setdefault((key, method), []).append(rich_obs)
        # Track request body keys for write dataflow diffing
        req_keys = obs.get("req_body_keys") or []
        if req_keys and method in {"POST", "PUT", "PATCH"}:
            self.dataflow.write_keys_by_origin.setdefault(origin, set()).update(
                str(k) for k in req_keys
            )

    def _is_typed_prereq_satisfied(
        self,
        prereqs: Optional[PrerequisiteSet],
        consumer_target: Optional[str] = None,
        now_ms: int = 0,
    ) -> bool:
        if prereqs is None or prereqs.is_empty():
            return True
        for pred in prereqs.all_of:
            matched = False
            for pid, cc in self.capability_contracts.items():
                prim = self.primitives.get(pid)
                if prim is not None and prim.invalidated:
                    continue
                if contract_satisfies_predicate(
                    cc,
                    pred,
                    consumer_target=consumer_target,
                    trust_edges=self.trust_edges,
                    targets=self.targets,
                    current_epoch=self.credential_epoch,
                    now_ms=now_ms,
                ):
                    matched = True
                    break
            if not matched:
                return False
        return True

    def _record_cracked_outer_gate(self, origin: str, family_or_kind: str) -> None:
        norm = normalize_origin_str(origin)
        if not norm:
            return
        fk = family_or_kind.strip().lower()
        if fk in {
            "client_identity_or_filter_bypass",
            "path_normalization_bypass",
            "auth_session",
            "admin_privilege",
            "request_signer",
        }:
            self.outer_gate_classes.setdefault(norm, set()).add(fk)

    def _wake_parked_intents_if_ready(self, revision: int) -> None:
        for intent in self.intents.values():
            if intent.status != IntentStatus.PARKED.value or intent.parked_by_guard:
                continue
            legacy_ok = all(
                self._has_verified_capability(cap) for cap in intent.required_capabilities
            )
            typed_ok = self._is_typed_prereq_satisfied(intent.prerequisites, intent.target)
            has_any_req = bool(intent.required_capabilities) or (
                intent.prerequisites is not None and not intent.prerequisites.is_empty()
            )
            if has_any_req and legacy_ok and typed_ok:
                intent.status = IntentStatus.OPEN.value
                intent.updated_at_revision = revision

    def _bridge_gaps_for_contract(
        self, primitive_id: str, cc: CapabilityContract, revision: int
    ) -> None:
        if not cc.verified or cc.effective_stage() != CapabilityVerificationStage.VERIFIED.value:
            return
        self.verified_capability_revisions.append(revision)
        if cc.target_scope.scope_kind == "exact_origin" and cc.target_scope.origin:
            self._record_cracked_outer_gate(cc.target_scope.origin, cc.family.family)
        elif cc.target_scope.scope_kind == "origin_set":
            for orig in cc.target_scope.origins:
                self._record_cracked_outer_gate(orig, cc.family.family)
        for gid, gap in self.gaps.items():
            if gap.status != GapStatus.OPEN.value:
                continue
            gap_prereq = self.gap_prerequisites.get(gid)
            if gap_prereq is not None and not gap_prereq.is_empty():
                if self._is_typed_prereq_satisfied(gap_prereq, gap.target):
                    if primitive_id not in gap.bridged_by_primitive_ids:
                        gap.bridged_by_primitive_ids.append(primitive_id)
                        gap.bridged_by_primitive_ids.sort()
                    gap.status = GapStatus.BRIDGED.value
                    gap.updated_at_revision = revision
        self._wake_parked_intents_if_ready(revision)

    def _bridge_gaps_for_primitive(self, prim: Primitive, revision: int) -> None:
        if prim.invalidated:
            return
        if prim.verified:
            self.verified_capability_revisions.append(revision)
            if prim.target:
                for fam in ("auth_session", "admin_privilege", "request_signer"):
                    if capability_matches(prim.kind, fam):
                        self._record_cracked_outer_gate(prim.target, fam)
        for gap in self.gaps.values():
            if gap.status != GapStatus.OPEN.value:
                continue
            # If the gap has a strict typed PrerequisiteSet bound, defer to typed check
            if gap.id in self.gap_prerequisites and not self.gap_prerequisites[gap.id].is_empty():
                continue
            if capability_matches(prim.kind, gap.required_capability):
                if prim.id not in gap.bridged_by_primitive_ids:
                    gap.bridged_by_primitive_ids.append(prim.id)
                    gap.bridged_by_primitive_ids.sort()
                if prim.verified:
                    gap.status = GapStatus.BRIDGED.value
                gap.updated_at_revision = revision
        if prim.verified:
            self._wake_parked_intents_if_ready(revision)

    def _prune_open_intents_for_closed_hypothesis(self, hyp: Hypothesis, revision: int) -> None:
        if hyp.status not in {
            HypothesisStatus.SUPPORTED.value,
            HypothesisStatus.REFUTED.value,
            HypothesisStatus.DEAD_END.value,
        }:
            return
        for intent in self.intents.values():
            if (
                intent.hypothesis_id == hyp.id
                and intent.status == IntentStatus.OPEN.value
                and intent.attempt_count == 0
            ):
                intent.status = IntentStatus.PRUNED.value
                intent.prune_reason = f"hypothesis_closed:{hyp.id}:{hyp.status}"
                intent.updated_at_revision = revision

    def is_obs_business_2xx(
        self, obs: Optional[Dict[str, Any]], *, strict_physical: bool = False
    ) -> bool:
        """Return True iff `obs` is an on-wire 2xx response representing real business success.

        Rejects soft-404/soft-500/WAF/auth-wall signals, calibrated `business_denied` codes,
        and (under `strict_physical=True`) unanchored / model-inferred envelope claims.
        """
        if not obs or not obs.get("on_wire"):
            return False
        status = obs.get("status")
        if not isinstance(status, int) or not (200 <= status <= 299):
            return False
        signal = str(obs.get("signal") or "").lower()
        if signal in {
            EndpointSignal.SOFT404.value,
            EndpointSignal.SOFT500.value,
            EndpointSignal.WAF_BLOCK.value,
            EndpointSignal.AUTH_WALL.value,
            EndpointSignal.DENIED.value,
            EndpointSignal.TRANSPORT_ERROR.value,
            EndpointSignal.NOT_FOUND.value,
        }:
            return False
        verdict = str(obs.get("envelope_verdict") or "").lower()
        if verdict == "business_denied":
            return False

        origin = str(obs.get("origin") or "").rstrip("/")
        bcode = obs.get("business_code")
        bcode_str = str(bcode) if bcode is not None and str(bcode) != "" else None
        cal = self.origin_envelope_calibrations.get(origin)
        if bcode_str and cal:
            if bcode_str in (cal.get("denied_codes") or []):
                return False
            if strict_physical:
                succ_map = cal.get("success_codes") or {}
                if bcode_str in succ_map:
                    if str(succ_map[bcode_str]).lower() != "physical_anchor":
                        return False
                elif verdict != "business_success":
                    return False

        if strict_physical:
            cal_src = str(obs.get("calibration_source") or "").lower()
            if cal_src and cal_src != "physical_anchor":
                return False
        return True

    def evaluate_surface_coverage_level(
        self, surface_key: str, risk_area: str
    ) -> CoverageEvidenceLevel:
        """Compute deterministic 7-level epistemic coverage for `(surface_key, risk_area)`."""
        rc_key = f"{surface_key.strip()}#{risk_area.strip().lower()}"
        rc = self.risk_coverage.get(rc_key)
        if rc:
            outcome = str(rc.get("outcome") or "").lower()
            if outcome == RiskCoverageOutcome.NOT_APPLICABLE.value:
                return CoverageEvidenceLevel.NOT_APPLICABLE
            if outcome == RiskCoverageOutcome.RULED_OUT.value:
                owner_h = rc.get("owner_control_artifact_hash")
                guard_hashes = list(rc.get("artifact_hashes") or [])
                owner_obs = self.obs_by_artifact.get(str(owner_h)) if owner_h else None
                has_valid_guard = any(
                    (g in self.obs_by_artifact)
                    and bool(self.obs_by_artifact[g].get("on_wire"))
                    and self.obs_by_artifact[g].get("status") not in {429, 502, 503, 504}
                    and self.obs_by_artifact[g].get("signal")
                    not in {EndpointSignal.WAF_BLOCK.value, EndpointSignal.TRANSPORT_ERROR.value}
                    for g in guard_hashes
                )
                if has_valid_guard and self.is_obs_business_2xx(owner_obs, strict_physical=True):
                    return CoverageEvidenceLevel.RULED_OUT
                return CoverageEvidenceLevel.INCONCLUSIVE
            if outcome == RiskCoverageOutcome.NEEDS_FOLLOW_UP.value:
                return CoverageEvidenceLevel.INCONCLUSIVE
            if outcome == RiskCoverageOutcome.REPORTED.value:
                return CoverageEvidenceLevel.DIFFERENTIATED

        # Fall back to wire observation history on `surface_key`
        wire_obs: List[Dict[str, Any]] = []
        for (sk, _method), items in self.method_wire_index.items():
            if sk == surface_key.strip():
                wire_obs.extend(items)
        if not wire_obs:
            if surface_key.strip() in self.endpoints:
                return CoverageEvidenceLevel.DISCOVERED
            return CoverageEvidenceLevel.DISCOVERED

        reached_obs = [
            o
            for o in wire_obs
            if o.get("signal")
            not in {
                EndpointSignal.TRANSPORT_ERROR.value,
                EndpointSignal.WAF_BLOCK.value,
                EndpointSignal.DENIED.value,
            }
            and o.get("status") not in {None, 429, 502, 503, 504}
        ]
        if not reached_obs:
            return CoverageEvidenceLevel.REQUESTED

        has_owner_2xx = any(
            self.is_obs_business_2xx(o, strict_physical=False) for o in reached_obs
        )
        distinct_roles = {str(o.get("role") or "") for o in reached_obs}
        distinct_vectors = {str(o.get("vector") or "") for o in reached_obs}
        if has_owner_2xx and (len(distinct_roles) >= 2 or len(distinct_vectors) >= 2):
            return CoverageEvidenceLevel.DIFFERENTIATED

        if rc and str(rc.get("outcome") or "").lower() == RiskCoverageOutcome.NO_ISSUE_OBSERVED.value:
            owner_h = rc.get("owner_control_artifact_hash")
            if owner_h and self.is_obs_business_2xx(
                self.obs_by_artifact.get(str(owner_h)), strict_physical=True
            ):
                return CoverageEvidenceLevel.DIFFERENTIATED
            return CoverageEvidenceLevel.INCONCLUSIVE

        return CoverageEvidenceLevel.REACHED

    def _has_verified_capability(self, req_cap: str) -> bool:
        return any(
            p.verified and not p.invalidated and capability_matches(p.kind, req_cap)
            for p in self.primitives.values()
        )

    def apply_v4_entry(self, entry: Dict[str, Any]) -> None:
        """Fold one verified Holmes V4 `LedgerEntry` into this `CaseState`."""
        rev = int(entry["revision"])
        ensure(
            rev == self.revision + 1,
            f"non-sequential V4 revision: expected {self.revision + 1}, got {rev}",
        )
        ev = entry.get("event")
        ensure(isinstance(ev, dict) and isinstance(ev.get("type"), str), "malformed V4 event")
        etype = ev["type"]

        if etype == "case_opened":
            ensure(not self.initialized, "case_opened may only appear once")
            self.initialized = True
            self.ledger_format = LedgerFormat.V4
            self.case_id = str(ev["case_id"])
            self.objective = str(ev["objective"])
            self.program_id = ev.get("program_id")
            self.program_name = ev.get("program_name")
            self.focus_targets = list(ev.get("focus_targets") or [])
            if ev.get("policy"):
                self.policy = copy.deepcopy(ev["policy"])
            for t in ev.get("targets") or []:
                self.targets[target_spec_canonical_key(t)] = copy.deepcopy(t)
        else:
            ensure(self.initialized, f"event '{etype}' arrived before case_opened")
            self._apply_v4_body(etype, ev, rev, entry)

        self.revision = rev
        self.head_hash = str(entry["hash"])

    def _apply_v4_body(
        self, etype: str, ev: Dict[str, Any], rev: int, entry: Dict[str, Any]
    ) -> None:
        if etype == "program_linked":
            self.program_id = ev.get("program_id")
            self.program_name = ev.get("program_name")
            if ev.get("focus_targets"):
                self.focus_targets = list(ev["focus_targets"])
        elif etype == "focus_targets_updated":
            self.focus_targets = list(ev.get("focus_targets") or [])
        elif etype == "targets_updated":
            for rk in ev.get("remove_keys") or []:
                self.targets.pop(rk, None)
            for t in ev.get("add") or []:
                self.targets[target_spec_canonical_key(t)] = copy.deepcopy(t)
        elif etype == "policy_updated":
            if ev.get("policy"):
                self.policy = copy.deepcopy(ev["policy"])
        elif etype == "case_paused":
            self.operational_state = CaseOperationalState.PAUSED.value
            self.execution_phase = CaseExecutionPhase.PAUSED.value
        elif etype == "case_resumed" or etype == "case_reopened":
            self.operational_state = CaseOperationalState.ACTIVE.value
            self.execution_phase = CaseExecutionPhase.ACTIVE.value
        elif etype == "case_stopped":
            self.operational_state = CaseOperationalState.STOPPED.value
            self.execution_phase = CaseExecutionPhase.STOPPED.value
        elif etype == "asset_discovered":
            asset = ev.get("asset") or {}
            aid = str(asset.get("id") or asset.get("value") or f"asset-{rev}")
            self.discovered_assets[aid] = copy.deepcopy(asset)
        elif etype == "asset_decision_recorded":
            aid = str(ev.get("asset_id", ""))
            if aid in self.discovered_assets:
                self.discovered_assets[aid]["approved"] = bool(ev.get("approve"))
        elif etype == "artifact_registered":
            meta = ArtifactMeta.from_dict(ev["meta"])
            self.artifacts[meta.hash] = meta
        elif etype == "execution_recorded":
            rec = ExecutionRecord.from_dict(ev["record"])
            self.executions[rec.id] = rec
            if rec.endpoint:
                self._record_endpoint_obs(rec.endpoint, rev)
        elif etype == "endpoints_observed":
            for obs in ev.get("observations") or []:
                self._record_endpoint_obs(obs, rev)
        elif etype == "approval_requested":
            req = ev.get("request") or {}
            if req.get("id"):
                self.pending_approvals[str(req["id"])] = copy.deepcopy(req)
        elif etype == "approval_resolved":
            self.pending_approvals.pop(str(ev.get("request_id", "")), None)
        elif etype == "tool_crystallized":
            tool = ev.get("tool") or {}
            if tool.get("id"):
                self.crystallized_tools[str(tool["id"])] = copy.deepcopy(tool)
        elif etype == "product_model_upserted":
            pm = ProductModel.from_dict(ev["model"])
            pm.updated_at_revision = rev
            pm.validate()
            self.product_models.setdefault(pm.id, {})[pm.version] = pm
            self.product_model_heads[pm.id] = max(
                self.product_model_heads.get(pm.id, 0), pm.version
            )
        elif etype == "invariant_upserted":
            inv = Invariant.from_dict(ev["invariant"])
            inv.updated_at_revision = rev
            inv.validate()
            self.invariants.setdefault(inv.id, {})[inv.version] = inv
            self.invariant_heads[inv.id] = max(
                self.invariant_heads.get(inv.id, 0), inv.version
            )
        elif etype == "assumption_upserted":
            asm = ImplementationAssumption.from_dict(ev["assumption"])
            asm.updated_at_revision = rev
            self.assumptions.setdefault(asm.id, {})[asm.version] = asm
            self.assumption_heads[asm.id] = max(
                self.assumption_heads.get(asm.id, 0), asm.version
            )
        elif etype == "hypothesis_upserted":
            hyp = Hypothesis.from_dict(ev["hypothesis"])
            hyp.updated_at_revision = rev
            hyp.validate()
            hyp.validate_evidence_backing(self.evidence_links)
            prev = self.hypotheses.get(hyp.id)
            # Monotonic deep_required protection
            if prev is not None and prev.deep_required:
                hyp.deep_required = True
            self.hypotheses[hyp.id] = hyp
            if hyp.status == HypothesisStatus.REFUTED.value and (
                prev is None or prev.status != HypothesisStatus.REFUTED.value
            ):
                self.refuted_hypothesis_revisions.append(rev)
            self._prune_open_intents_for_closed_hypothesis(hyp, rev)
        elif etype == "cognition_note_recorded":
            note = CognitionNote.from_dict(ev["note"])
            note.recorded_at_revision = rev
            self.notes[note.id] = note
        elif etype == "cognition_notes_batch_recorded":
            for raw_n in ev.get("notes") or []:
                note = CognitionNote.from_dict(raw_n)
                note.recorded_at_revision = rev
                self.notes[note.id] = note
        elif etype == "goal_upserted":
            goal = Goal.from_dict(ev["goal"])
            goal.updated_at_revision = rev
            self.goals[goal.id] = goal
        elif etype == "intent_upserted":
            intent = Intent.from_dict(ev["intent"])
            intent.updated_at_revision = rev
            intent.validate()
            self.intents[intent.id] = intent
        elif etype == "intent_claimed":
            iid = str(ev["intent_id"])
            if iid in self.intents:
                it = self.intents[iid]
                it.status = IntentStatus.CLAIMED.value
                it.claimed_by = str(ev["worker_id"])
                it.lease_expires_at_ms = int(ev["lease_expires_at_ms"])
                it.attempt_count += 1
                it.updated_at_revision = rev
        elif etype == "primitive_recorded":
            prim = Primitive.from_dict(ev["primitive"])
            prim.recorded_at_revision = rev
            prim.validate()
            self.primitives[prim.id] = prim
            self._bridge_gaps_for_primitive(prim, rev)
        elif etype == "primitive_invalidated":
            pid = str(ev["primitive_id"])
            if pid in self.primitives:
                self.primitives[pid].invalidated = True
                self.primitives[pid].invalidated_reason = str(ev.get("reason", ""))
        elif etype == "gap_upserted":
            gap = Gap.from_dict(ev["gap"])
            gap.updated_at_revision = rev
            gap.validate()
            self.gaps[gap.id] = gap
        elif etype == "dead_end_recorded":
            de = DeadEnd.from_dict(ev["dead_end"])
            de.recorded_at_revision = rev
            self.dead_ends[de.fingerprint] = de
        elif etype == "finding_proposed":
            finding = Finding.from_dict(ev["finding"])
            finding.proposed_at_revision = rev
            self.findings[finding.id] = finding
        elif etype == "finding_curated":
            patch = ev.get("patch") or {}
            fid = str(patch.get("finding_id", ""))
            if fid in self.findings:
                f = self.findings[fid]
                old_claim_hash = f.canonical_claim_hash()
                for field_name in (
                    "title",
                    "cwe",
                    "target",
                    "summary",
                    "impact",
                    "remediation",
                    "root_cause_key",
                    "claim_kind",
                    "claim",
                    "merged_into",
                    "appends_to",
                    "granularity",
                ):
                    if patch.get(field_name) is not None:
                        setattr(f, field_name, patch[field_name])
                if patch.get("class") is not None:
                    f.finding_class = str(patch["class"])
                if patch.get("severity_candidate") is not None:
                    f.severity_candidate = str(patch["severity_candidate"])
                if patch.get("verification") is not None:
                    f.verification = copy.deepcopy(patch["verification"])
                if patch.get("add_artifact_hashes"):
                    f.artifact_hashes = sorted(
                        set(f.artifact_hashes) | set(patch["add_artifact_hashes"])
                    )
                if patch.get("add_primitive_ids"):
                    f.primitive_ids = sorted(
                        set(f.primitive_ids) | set(patch["add_primitive_ids"])
                    )
                # Semantic curation guard: mutating falsifiable claim fields demotes Verified/Signed back to Candidate
                new_claim_hash = f.canonical_claim_hash()
                if old_claim_hash != new_claim_hash and f.status in {
                    FindingStatus.VERIFIED.value,
                    FindingStatus.SIGNED.value,
                }:
                    f.status = FindingStatus.CANDIDATE.value
                    f.signoff = None
        elif etype == "finding_verified":
            receipt = ev.get("receipt") or {}
            fid = str(receipt.get("finding_id", ""))
            if fid in self.findings:
                f = self.findings[fid]
                f.verifications.append(copy.deepcopy(receipt))
                outcome = str(receipt.get("outcome", "")).lower()
                if outcome in {"verified", "passed", "confirmed"}:
                    f.status = FindingStatus.VERIFIED.value
                    self.finding_verified_revisions.append(rev)
                elif outcome in {"falsified", "rejected"}:
                    f.status = FindingStatus.REJECTED.value
        elif etype == "finding_signed":
            fid = str(ev.get("finding_id", ""))
            if fid in self.findings:
                f = self.findings[fid]
                approved = bool(ev.get("approved"))
                f.status = FindingStatus.SIGNED.value if approved else FindingStatus.REJECTED.value
                f.signoff = {
                    "approved": approved,
                    "reason": str(ev.get("reason", "")),
                    "signed_at_revision": rev,
                    "signed_at_ms": int(entry.get("timestamp_ms", 0)),
                }
        elif etype == "finding_preflight_recorded":
            fid = str(ev.get("finding_id", ""))
            self.finding_preflight_receipts.setdefault(fid, []).append(
                copy.deepcopy(ev.get("receipt") or {})
            )
        elif etype == "mind_palace_linked":
            self.mind_palace_dir = str(ev.get("directory") or "")
        elif etype == "differential_experiment_recorded":
            rec = ev.get("record") or {}
            if rec.get("id"):
                self.differential_experiments[str(rec["id"])] = copy.deepcopy(rec)
        elif etype == "episodic_card_imported":
            if ev.get("card"):
                self.imported_episodic_cards.append(copy.deepcopy(ev["card"]))
        elif etype == "intel_taint_propagated":
            self.intel_tainted = True
        elif etype == "origin_baseline_calibrated":
            orig = str(ev.get("origin", "")).rstrip("/")
            self.origin_baselines[orig] = copy.deepcopy(ev)
        elif etype == "origin_envelope_calibrated":
            orig = str(ev.get("origin", "")).rstrip("/")
            cal = self.origin_envelope_calibrations.setdefault(
                orig, {"denied_codes": [], "success_codes": {}}
            )
            code = str(ev.get("business_code", ""))
            verdict = str(ev.get("verdict", ""))
            if verdict == "business_denied":
                if code not in cal["denied_codes"]:
                    cal["denied_codes"].append(code)
            elif verdict == "business_success":
                cal["success_codes"][code] = str(ev.get("source", "physical_anchor"))
        elif etype == "risk_coverage_recorded":
            rc = ev.get("entry") or {}
            key = f"{rc.get('surface_key', '')}#{str(rc.get('risk_area', '')).lower()}"
            if key not in self.risk_coverage or self.risk_coverage[key].get("outcome") != rc.get("outcome"):
                self.coverage_progress_revisions.append(rev)
            self.risk_coverage[key] = copy.deepcopy(rc)
        elif etype == "direction_deferred":
            dd = DeferredDirection.from_dict(ev["deferral"])
            self.deferred_directions[dd.id] = dd
        elif etype == "anomaly_lead_recorded":
            lead = AnomalyLead.from_dict(ev["lead"])
            lead.recorded_at_revision = rev
            self.anomaly_leads[lead.id] = lead
        elif etype == "blocked_edge_upserted":
            edge = ev.get("edge") or {}
            eid = str(edge.get("id") or f"be-{rev}")
            self.blocked_edges[eid] = copy.deepcopy(edge)
        elif etype == "attempt_started":
            att = Attempt.from_dict(ev["attempt"])
            att.updated_at_revision = rev
            self.attempts[att.id] = att
            self.attempt_start_revisions[att.id] = rev
            if att.intent_id in self.intents:
                self.intents[att.intent_id].active_attempt_id = att.id
        elif etype == "attempt_finished":
            aid = str(ev["attempt_id"])
            if aid in self.attempts:
                att = self.attempts[aid]
                att.outcome = str(ev.get("outcome", AttemptOutcome.OUTCOME_UNKNOWN.value))
                att.status = AttemptStatus.SUCCEEDED.value if att.outcome in {
                    "completed", "parked", "escalated", "exhausted"
                } else (
                    AttemptStatus.FAILED.value if att.outcome == "failed"
                    else AttemptStatus.ABORTED.value if att.outcome == "aborted"
                    else AttemptStatus.OUTCOME_UNKNOWN.value
                )
                att.finished_at_ms = int(entry.get("timestamp_ms", 0))
                if ev.get("usage"):
                    att.tokens_used = dict(ev["usage"])
                att.tool_call_count = int(ev.get("tool_call_count", att.tool_call_count))
                if ev.get("capsule_hash"):
                    att.lineage_capsule_hash = str(ev["capsule_hash"])
                att.updated_at_revision = rev
        elif etype == "evidence_linked":
            for raw_l in ev.get("links") or []:
                self.evidence_links.append(EvidenceLink.from_dict(raw_l))
        elif etype == "attempt_settlement_committed":
            commit = ev["commit"]
            iid = str(commit["intent_id"])
            lease_owner = str(commit["lease_owner"])
            existing_intent = self.intents.get(iid)
            if (
                existing_intent is not None
                and existing_intent.claimed_by
                and existing_intent.claimed_by != lease_owner
            ):
                raise KernelError(
                    f"lease fence violation: intent '{iid}' owned by "
                    f"'{existing_intent.claimed_by}', not '{lease_owner}'"
                )
            intent_after = Intent.from_dict(commit["intent_after"])
            intent_after.updated_at_revision = rev
            self.intents[intent_after.id] = intent_after
            aid = str(commit["attempt_id"])
            if aid in self.attempts:
                att = self.attempts[aid]
                att.outcome = str(commit["attempt_outcome"])
                att.status = AttemptStatus.SUCCEEDED.value
                att.finished_at_ms = int(entry.get("timestamp_ms", 0))
                if commit.get("usage"):
                    att.tokens_used = dict(commit["usage"])
                att.tool_call_count = int(commit.get("tool_call_count", att.tool_call_count))
                if commit.get("capsule_hash"):
                    att.lineage_capsule_hash = str(commit["capsule_hash"])
                att.updated_at_revision = rev
            cov_added = False
            for rc in commit.get("risk_coverage") or []:
                key = f"{rc.get('surface_key', '')}#{str(rc.get('risk_area', '')).lower()}"
                if key not in self.risk_coverage or self.risk_coverage[key].get("outcome") != rc.get("outcome"):
                    cov_added = True
                self.risk_coverage[key] = copy.deepcopy(rc)
            if cov_added:
                self.coverage_progress_revisions.append(rev)
            for de_raw in commit.get("dead_ends") or []:
                de = DeadEnd.from_dict(de_raw)
                de.recorded_at_revision = rev
                self.dead_ends[de.fingerprint] = de
            for gap_raw in commit.get("gaps") or []:
                gap = Gap.from_dict(gap_raw)
                gap.updated_at_revision = rev
                self.gaps[gap.id] = gap
            for dd_raw in commit.get("deferred_directions") or []:
                dd = DeferredDirection.from_dict(dd_raw)
                self.deferred_directions[dd.id] = dd
            for edge_raw in commit.get("blocked_edges") or []:
                eid = str(edge_raw.get("id") or f"be-{rev}")
                self.blocked_edges[eid] = copy.deepcopy(edge_raw)
            for lead_raw in commit.get("anomaly_leads") or []:
                lead = AnomalyLead.from_dict(lead_raw)
                lead.recorded_at_revision = rev
                self.anomaly_leads[lead.id] = lead
            for note_raw in commit.get("recon_notes") or []:
                note = CognitionNote.from_dict(note_raw)
                note.recorded_at_revision = rev
                self.notes[note.id] = note
            for link_raw in commit.get("evidence_links") or []:
                self.evidence_links.append(EvidenceLink.from_dict(link_raw))
            self.attempt_history.append(
                {
                    "attempt_id": aid,
                    "intent_id": iid,
                    "outcome": str(commit["attempt_outcome"]),
                    "verdict_kind": (
                        (intent_after.settlement_verdict or {}).get("kind")
                        if isinstance(intent_after.settlement_verdict, dict)
                        else None
                    ),
                    "coverage_progress": cov_added,
                    "started_at_revision": self.attempt_start_revisions.get(aid, rev),
                    "revision": rev,
                }
            )
        elif etype == "parameter_dataflow_observed":
            exec_id = str(ev.get("execution_id", ""))
            exec_rec = self.executions.get(exec_id)
            origin = ""
            if exec_rec and exec_rec.endpoint:
                origin = str(exec_rec.endpoint.get("origin", "")).rstrip("/")
            if origin:
                for k in ev.get("resp_body_keys") or []:
                    self.dataflow.read_keys_by_origin.setdefault(origin, set()).add(str(k))
            for sr in ev.get("secret_refs") or []:
                self.dataflow.secret_refs.append(copy.deepcopy(sr))
        elif etype == "workflow_state_graph_upserted":
            wg = WorkflowStateGraph.from_dict(ev["graph"])
            self.workflow_graphs[wg.workflow_id] = wg
        elif etype == "capability_contract_bound":
            pid = str(ev.get("primitive_id", ""))
            cc = CapabilityContract.from_dict(ev.get("contract") or {})
            if cc.created_at_revision == 0:
                cc.created_at_revision = rev
            self.capability_contracts[pid] = cc
            self._bridge_gaps_for_contract(pid, cc, rev)
        elif etype == "prerequisite_set_bound":
            skind = str(ev.get("subject_kind", "")).strip().lower()
            sid = str(ev.get("subject_id", ""))
            pset = PrerequisiteSet.from_dict(ev.get("prerequisites") or {})
            if skind == "intent" and sid in self.intents:
                self.intents[sid].prerequisites = pset if not pset.is_empty() else None
                self.intents[sid].updated_at_revision = rev
            elif skind == "gap":
                self.gap_prerequisites[sid] = pset
            elif skind == "blocked_edge":
                self.blocked_edge_prerequisites[sid] = pset
        elif etype == "cross_origin_trust_edge_upserted":
            eid = str(ev.get("edge_id", f"te-{rev}"))
            edge = CrossOriginTrustEdge.from_dict(ev.get("edge") or {})
            if self.targets:
                for ext_orig in edge.referenced_external_origins():
                    if (
                        ext_orig.startswith("http://") or ext_orig.startswith("https://")
                    ) and not origin_authorized_by_case_targets(ext_orig, self.targets):
                        raise KernelError(
                            f"CrossOriginTrustEdge '{eid}' references unauthorized origin: {ext_orig}"
                        )
            self.trust_edges[eid] = edge
        elif etype == "operator_action_upserted":
            item = ev.get("item") or {}
            if item.get("id"):
                self.pending_operator_actions[str(item["id"])] = copy.deepcopy(item)
        else:
            # Forward-compatible passthrough for platform-only or future V4 events
            self.passthrough_event_count += 1

    # ------------------------------------------------------------------
    # Holmes V3 -> Unified 4th-gen CaseState Isomorphic Folding
    # ------------------------------------------------------------------

    def apply_v3_case_and_events(
        self, case_meta: Dict[str, Any], events: Sequence[Dict[str, Any]]
    ) -> None:
        """Fold a verified Holmes V3 (`case.json` + SHA-256 `events.jsonl`) into unified `CaseState`."""
        self.initialized = True
        self.ledger_format = LedgerFormat.V3
        self.v3_metadata = copy.deepcopy(case_meta)
        self.case_id = str(case_meta.get("case_id", "v3-case"))
        target_url = str(case_meta.get("target", "")).strip()
        brand = case_meta.get("brand")
        self.objective = (
            f"Holmes V3 {case_meta.get('engagement', 'authorized')} investigation on "
            f"{brand or target_url}"
        )

        # Populate targets from V3 case.json
        if target_url and target_url != "https://campaign.invalid":
            spec: Dict[str, Any] = {"kind": "web_origin", "origin": target_url.rstrip("/")}
            self.targets[target_spec_canonical_key(spec)] = spec
        if brand:
            org_id = f"org-{self.case_id}"
            org_spec: Dict[str, Any] = {"kind": "organization", "id": org_id, "name": str(brand)}
            self.targets[target_spec_canonical_key(org_spec)] = org_spec
        for idx, sr in enumerate(case_meta.get("source_roots") or [], 1):
            repo_spec: Dict[str, Any] = {"kind": "repo_path", "id": f"repo-{idx}", "path": str(sr)}
            self.targets[target_spec_canonical_key(repo_spec)] = repo_spec

        # Populate policy hints from V3 scope
        scope = case_meta.get("scope") or {}
        if scope.get("allow"):
            for host in scope["allow"]:
                h = str(host).strip().lower()
                if h.startswith("*."):
                    ws: Dict[str, Any] = {"kind": "domain_wildcard", "pattern": h}
                    self.targets[target_spec_canonical_key(ws)] = ws
        if scope.get("deny"):
            self.policy["deny_rules"] = [
                {
                    "id": f"v3-deny-{i}",
                    "label": str(d),
                    "path_pattern": str(d) if str(d).startswith("/") else "/*",
                    "host": None if str(d).startswith("/") else str(d).lower(),
                    "reason": "Imported from V3 case.json scope.deny",
                    "source": "v3_scope",
                    "created_at_ms": 0,
                    "active": True,
                }
                for i, d in enumerate(scope["deny"], 1)
            ]

        for ev in events:
            self.apply_v3_event(ev)

    def apply_v3_event(self, ev: Dict[str, Any]) -> None:
        seq = int(ev["seq"])
        etype = str(ev["type"])
        payload = ev.get("payload") or {}
        ehash = str(ev["event_hash"])
        default_target = (
            next(iter(self.targets.keys()))
            if self.targets
            else str((self.v3_metadata or {}).get("target") or "*")
        )

        if etype == "case_initialized":
            pass
        elif etype == "goal_added":
            gid = str(payload["id"])
            status_map = {
                "planned": GoalStatus.OPEN.value,
                "active": GoalStatus.IN_PROGRESS.value,
                "paused": GoalStatus.OPEN.value,
                "completed": GoalStatus.COMPLETED.value,
                "dropped": GoalStatus.ABANDONED.value,
                "superseded": GoalStatus.ABANDONED.value,
            }
            prio_map = {"p0": 260, "p1": 140, "p2": 90}
            self.goals[gid] = Goal(
                id=gid,
                parent_id=payload.get("parent_id"),
                title=str(payload.get("statement", gid)),
                target=default_target,
                status=status_map.get(str(payload.get("status", "planned")), GoalStatus.OPEN.value),
                priority=prio_map.get(str(payload.get("priority", "p1")).lower(), 100),
                created_by_role=ActorRole.LEAD.value,
                updated_at_revision=seq,
            )
            if seq <= 2 and payload.get("statement"):
                self.objective = str(payload["statement"])
        elif etype == "goal_reviewed":
            gid = str(payload.get("goal_id") or payload.get("id") or "")
            if gid in self.goals and payload.get("status"):
                status_map = {
                    "planned": GoalStatus.OPEN.value,
                    "active": GoalStatus.IN_PROGRESS.value,
                    "paused": GoalStatus.OPEN.value,
                    "completed": GoalStatus.COMPLETED.value,
                    "dropped": GoalStatus.ABANDONED.value,
                    "superseded": GoalStatus.ABANDONED.value,
                }
                self.goals[gid].status = status_map.get(
                    str(payload["status"]), self.goals[gid].status
                )
                self.goals[gid].updated_at_revision = seq
        elif etype == "threat_added":
            tid = str(payload["id"])
            pm_id = f"pm-{tid.lower()}"
            ver = self.product_model_heads.get(pm_id, 0) + 1
            stmt = str(
                payload.get("title")
                or payload.get("scenario")
                or payload.get("summary")
                or tid
            )
            pm = ProductModel(
                id=pm_id,
                target=str(payload.get("surface") or default_target),
                version=ver,
                entries=[
                    ProductModelEntry(
                        id=f"e-{tid.lower()}",
                        kind=ProductModelEntryKind.TRUST_BOUNDARY.value,
                        statement=stmt,
                        basis=CognitiveBasis.INFERRED.value,
                    )
                ],
                updated_at_revision=seq,
            )
            self.product_models.setdefault(pm_id, {})[ver] = pm
            self.product_model_heads[pm_id] = ver
            inv_id = f"inv-{tid.lower()}"
            inv_ver = self.invariant_heads.get(inv_id, 0) + 1
            inv = Invariant(
                id=inv_id,
                target=pm.target,
                version=inv_ver,
                product_model_ref=VersionedObjectRef(object_id=pm_id, version=ver),
                statement=str(payload.get("invariant") or stmt),
                updated_at_revision=seq,
            )
            self.invariants.setdefault(inv_id, {})[inv_ver] = inv
            self.invariant_heads[inv_id] = inv_ver
        elif etype == "context_card_recorded":
            cc_id = str(payload["id"])
            feat = str(payload.get("feature") or cc_id)
            asset_id = str(payload.get("asset_id") or default_target)
            pm_id = f"pm-{asset_id.lower()}-{feat.lower()}".replace(" ", "-")[:64]
            pm_id = "".join(ch if ch.isalnum() or ch in "-_." else "-" for ch in pm_id).strip("-") or cc_id
            ver = self.product_model_heads.get(pm_id, 0) + 1
            pm = ProductModel(
                id=pm_id,
                target=asset_id,
                version=ver,
                entries=[
                    ProductModelEntry(
                        id=cc_id.lower(),
                        kind=ProductModelEntryKind.ENTITY.value,
                        statement=str(payload.get("note") or f"V3 ContextCard {cc_id} ({feat})"),
                        basis=CognitiveBasis.OBSERVED.value,
                    )
                ],
                updated_at_revision=seq,
            )
            self.product_models.setdefault(pm_id, {})[ver] = pm
            self.product_model_heads[pm_id] = ver
        elif etype == "hypothesis_added":
            hid = str(payload["id"])
            claim = str(payload.get("claim", hid))
            falsifier = str(payload.get("falsifier", ""))
            self.hypotheses[hid] = Hypothesis(
                id=hid,
                target=str(payload.get("surface") or default_target),
                title=claim[:240],
                mechanism=claim,
                status=HypothesisStatus.OPEN.value,
                expected_observations=list(payload.get("predictions") or []),
                falsification_conditions=[falsifier] if falsifier else [],
                deep_required=(str(payload.get("priority", "")).lower() == "p0"),
                updated_at_revision=seq,
            )
        elif etype == "hypothesis_state_changed":
            hid = str(payload.get("hypothesis_id") or payload.get("id") or "")
            if hid in self.hypotheses:
                st_map = {
                    "open": HypothesisStatus.OPEN.value,
                    "active": HypothesisStatus.ACTIVE.value,
                    "paused": HypothesisStatus.PARKED.value,
                    "superseded": HypothesisStatus.DEAD_END.value,
                    "confirmed": HypothesisStatus.SUPPORTED.value,
                    "rejected": HypothesisStatus.REFUTED.value,
                    "inconclusive": HypothesisStatus.INCONCLUSIVE.value,
                }
                self.hypotheses[hid].status = st_map.get(
                    str(payload.get("status", "open")), self.hypotheses[hid].status
                )
                self.hypotheses[hid].updated_at_revision = seq
                if self.hypotheses[hid].status == HypothesisStatus.REFUTED.value:
                    self.refuted_hypothesis_revisions.append(seq)
                self._prune_open_intents_for_closed_hypothesis(self.hypotheses[hid], seq)
        elif etype == "resolution_added":
            hid = str(payload.get("hypothesis_id", ""))
            if hid in self.hypotheses:
                rmap = {
                    "confirmed": HypothesisStatus.SUPPORTED.value,
                    "rejected": HypothesisStatus.REFUTED.value,
                    "inconclusive": HypothesisStatus.INCONCLUSIVE.value,
                }
                self.hypotheses[hid].status = rmap.get(
                    str(payload.get("status", "inconclusive")),
                    HypothesisStatus.INCONCLUSIVE.value,
                )
                self.hypotheses[hid].updated_at_revision = seq
                if self.hypotheses[hid].status == HypothesisStatus.REFUTED.value:
                    self.refuted_hypothesis_revisions.append(seq)
                self._prune_open_intents_for_closed_hypothesis(self.hypotheses[hid], seq)
        elif etype == "step_added":
            sid = str(payload["id"])
            kind_map = {
                "discovery": IntentKind.EXPLORE.value,
                "context": IntentKind.MODULE_MAP.value,
                "model": IntentKind.MODULE_MAP.value,
                "hypothesis": IntentKind.DEEP_DIVE.value,
                "experiment": IntentKind.DEEP_STRIKE.value,
                "knowledge": IntentKind.EXPLORE.value,
                "human": IntentKind.VERIFY.value,
                "wildcard": IntentKind.DEEP_DIVE.value,
            }
            desc = str(payload.get("description", sid))
            self.intents[sid] = Intent(
                id=sid,
                title=desc[:240],
                description=desc,
                kind=kind_map.get(str(payload.get("kind", "discovery")), IntentKind.EXPLORE.value),
                target=default_target,
                priority=120 if payload.get("external") else 100,
                status=IntentStatus.OPEN.value,
                goal_id=payload.get("goal_id"),
                updated_at_revision=seq,
            )
        elif etype == "step_reviewed":
            sid = str(payload.get("step_id") or payload.get("id") or "")
            if sid in self.intents:
                v3_st = str(payload.get("status", "candidate"))
                st_map = {
                    "candidate": IntentStatus.OPEN.value,
                    "selected": IntentStatus.OPEN.value,
                    "running": IntentStatus.CLAIMED.value,
                    "completed": IntentStatus.COMPLETED.value,
                    "blocked": IntentStatus.PARKED.value,
                    "dropped": IntentStatus.PRUNED.value,
                    "superseded": IntentStatus.MERGED.value,
                }
                self.intents[sid].status = st_map.get(v3_st, self.intents[sid].status)
                reason_str = str(payload.get("reason") or "")
                if reason_str:
                    self.intents[sid].outcome_summary = reason_str
                if v3_st == "running":
                    self.intents[sid].attempt_count += 1
                    for tok in reason_str.split():
                        if tok.startswith("claimed_by:"):
                            self.intents[sid].claimed_by = tok.split(":", 1)[1]
                        elif tok.startswith("lease_expires_at_ms="):
                            try:
                                self.intents[sid].lease_expires_at_ms = int(tok.split("=", 1)[1])
                            except ValueError:
                                pass
                elif v3_st in {"completed", "blocked", "dropped", "superseded", "candidate"}:
                    self.intents[sid].claimed_by = None
                    self.intents[sid].lease_expires_at_ms = None
                self.intents[sid].updated_at_revision = seq
                if v3_st == "blocked":
                    gap_id = f"gap-{sid.lower()}"
                    self.gaps[gap_id] = Gap(
                        id=gap_id,
                        target=self.intents[sid].target or default_target,
                        description=str(payload.get("reason") or f"V3 blocked step {sid}"),
                        required_capability="prerequisite",
                        status=GapStatus.OPEN.value,
                        updated_at_revision=seq,
                    )
        elif etype == "decision_added":
            selected = payload.get("step_id") or payload.get("selected_step_id")
            if selected and str(selected) in self.intents:
                self.intents[str(selected)].priority = max(
                    self.intents[str(selected)].priority, 150
                )
        elif etype == "experiment_added":
            xid = str(payload["id"])
            hids = list(payload.get("hypothesis_ids") or [])
            att_id = f"att-{xid.lower()}"
            self.attempts[att_id] = Attempt(
                id=att_id,
                intent_id=xid,
                worker_id="v3-host",
                hypothesis_id=str(hids[0]) if hids else None,
                status=AttemptStatus.SCHEDULED.value,
                attribution_confidence=AttributionConfidence.INFERRED.value,
                updated_at_revision=seq,
            )
        elif etype == "experiment_started":
            xid = str(payload.get("experiment_id") or payload.get("id") or "")
            att_id = f"att-{xid.lower()}"
            if att_id in self.attempts:
                self.attempts[att_id].status = AttemptStatus.RUNNING.value
                self.attempts[att_id].updated_at_revision = seq
        elif etype == "experiment_closed":
            xid = str(payload.get("experiment_id") or payload.get("id") or "")
            att_id = f"att-{xid.lower()}"
            if att_id in self.attempts:
                self.attempts[att_id].status = AttemptStatus.SUCCEEDED.value
                self.attempts[att_id].outcome = AttemptOutcome.COMPLETED.value
                self.attempts[att_id].updated_at_revision = seq
        elif etype == "evidence_added":
            eid = str(payload["id"])
            hid = str(payload.get("hypothesis_id", ""))
            xid = str(payload.get("experiment_id") or "v3-direct")
            summary = payload.get("summary")
            summary_str = (
                summary.get("preview", str(summary)) if isinstance(summary, dict) else str(summary or "")
            )
            art = payload.get("artifact")
            art_hash = (
                str(art.get("sha256"))
                if isinstance(art, dict) and art.get("sha256")
                else str(payload.get("content_sha256") or ehash)
            )
            self.artifacts[art_hash] = ArtifactMeta(
                hash=art_hash,
                media_type="text/plain",
                label=f"v3:{eid}",
                byte_len=int(art.get("size", len(summary_str.encode("utf-8"))))
                if isinstance(art, dict)
                else len(summary_str.encode("utf-8")),
                captured_at_ms=0,
                captured_by="v3-host",
            )
            self.executions[eid] = ExecutionRecord(
                id=eid,
                actor=ActorRole.WORKER.value,
                actor_id="v3-host",
                tool="v3_evidence",
                target=default_target,
                args_preview=summary_str[:200],
                status=ExecutionStatus.SUCCEEDED.value,
                artifact_hashes=[art_hash],
                attempt_id=f"att-{xid.lower()}" if xid != "v3-direct" else None,
            )
            rel_map = {
                "supports": EvidenceRelation.SUPPORTING.value,
                "contradicts": EvidenceRelation.CONTRADICTING.value,
                "neutral": EvidenceRelation.OWNER_BASELINE.value,
            }
            self.evidence_links.append(
                EvidenceLink(
                    attempt_id=f"att-{xid.lower()}" if xid != "v3-direct" else "v3-direct",
                    execution_id=eid,
                    artifact_hash=art_hash,
                    relation=rel_map.get(str(payload.get("relation", "neutral")), EvidenceRelation.SUPPORTING.value),
                    subject={"kind": "hypothesis", "id": hid} if hid else {"kind": "coverage_cell", "key": default_target},
                    note=summary_str[:256],
                )
            )
            if hid in self.hypotheses:
                if payload.get("relation") == "supports" and art_hash not in self.hypotheses[hid].supporting_artifacts:
                    self.hypotheses[hid].supporting_artifacts.append(art_hash)
                elif payload.get("relation") == "contradicts" and art_hash not in self.hypotheses[hid].contrary_artifacts:
                    self.hypotheses[hid].contrary_artifacts.append(art_hash)
        elif etype == "capability_primitive_added":
            cpid = str(payload["id"])
            verif = str(payload.get("verification", "speculative"))
            self.primitives[cpid] = Primitive(
                id=cpid,
                kind=str(payload.get("capability", "custom"))[:128],
                target=default_target,
                summary=str(payload.get("note") or payload.get("capability") or cpid)[:500],
                artifact_hashes=[ehash],
                verified=(verif in {"observed", "derived"}),
                invalidated=(str(payload.get("validity", "current")) != "current"),
                recorded_at_revision=seq,
            )
            self._bridge_gaps_for_primitive(self.primitives[cpid], seq)
        elif etype == "blindspot_added":
            bid = str(payload["id"])
            area = str(payload.get("area", bid))
            reason = str(payload.get("reason", ""))
            self.gaps[bid] = Gap(
                id=bid,
                target=default_target,
                description=f"{area}: {reason}".strip(": "),
                required_capability="coverage_or_access",
                status=GapStatus.OPEN.value,
                updated_at_revision=seq,
            )
            self.deferred_directions[bid] = DeferredDirection(
                id=bid,
                kind="deferred",
                workstream=area,
                reason=reason or "Recorded as V3 blindspot",
                affected_scope=default_target,
                actor=ActorRole.LEAD.value,
                resolved=False,
            )
        elif etype == "blindspot_reviewed":
            bid = str(payload.get("blindspot_id") or payload.get("id") or "")
            if str(payload.get("status", "")).lower() in {"closed", "resolved"}:
                if bid in self.gaps:
                    self.gaps[bid].status = GapStatus.CLOSED.value
                if bid in self.deferred_directions:
                    self.deferred_directions[bid].resolved = True
        elif etype == "lead_added":
            lid = str(payload["id"])
            self.anomaly_leads[lid] = AnomalyLead(
                id=lid,
                kind=str(payload.get("surface") or "v3_lead"),
                target=str(payload.get("feature") or default_target),
                summary=str(payload.get("summary", lid)),
                artifact_hashes=[ehash],
                recorded_at_revision=seq,
            )
        elif etype == "exchange_registered":
            ex_id = str(payload.get("id") or f"ex-{seq}")
            summary = str(payload.get("summary") or payload.get("claim") or f"V3 exchange {ex_id}")
            self.anomaly_leads[ex_id] = AnomalyLead(
                id=ex_id,
                kind="v3_exchange",
                target=default_target,
                summary=summary,
                artifact_hashes=[ehash],
                recorded_at_revision=seq,
            )
            self.notes[f"note-{ex_id.lower()}"] = CognitionNote(
                id=f"note-{ex_id.lower()}",
                kind=NoteKind.LEARNING.value,
                target=default_target,
                content=f"[V3 Exchange {ex_id}] {summary}",
                recorded_at_revision=seq,
            )
        elif etype == "reasoning_note_registered":
            rn_id = str(payload.get("id") or f"rn-{seq}")
            content = str(payload.get("content") or payload.get("summary") or rn_id)
            self.notes[rn_id] = CognitionNote(
                id=rn_id,
                kind=NoteKind.MODELING.value,
                target=default_target,
                content=content,
                recorded_at_revision=seq,
            )
        elif etype == "asset_baseline_recorded":
            orig = str(payload.get("asset_id") or default_target)
            self.origin_baselines[orig] = copy.deepcopy(payload)
        elif etype == "entry_recorded":
            url_str = str(payload.get("url") or payload.get("path") or "/")
            method = str(payload.get("method") or "GET").upper()
            self._record_endpoint_obs(
                {
                    "origin": default_target,
                    "path": url_str,
                    "path_template": url_str,
                    "method": method,
                    "role": "v3",
                    "vector": "",
                    "signal": EndpointSignal.DISCOVERED.value,
                    "on_wire": False,
                },
                seq,
            )
        elif etype == "campaign_asset_added":
            aid = str(payload.get("id") or f"a-{seq}")
            self.discovered_assets[aid] = copy.deepcopy(payload)
        elif etype == "finding_added":
            fid = str(payload["id"])
            sev = str(payload.get("severity", "medium")).lower()
            if sev not in {"critical", "high", "medium", "low", "info"}:
                sev = "medium"
            self.findings[fid] = Finding(
                id=fid,
                title=str(payload.get("title", fid)),
                finding_class=FindingClass.WEB_API.value,
                severity_candidate=sev,
                target=str(payload.get("affected_asset") or payload.get("target") or default_target),
                summary=str(payload.get("summary") or payload.get("title") or fid),
                impact=str(payload.get("impact") or "See V3 finding evidence"),
                artifact_hashes=[ehash],
                verification={
                    "kind": "command_poc",
                    "command": "echo",
                    "args": [f"v3-finding:{fid}"],
                },
                status=FindingStatus.CANDIDATE.value,
                proposed_by="v3-host",
                proposed_at_revision=seq,
            )
        elif etype == "validation_added":
            fid = str(payload.get("finding_id", ""))
            if fid in self.findings:
                verdict = str(payload.get("verdict") or payload.get("status") or "").lower()
                self.findings[fid].verifications.append(copy.deepcopy(payload))
                if verdict in {"confirmed", "verified", "passed", "valid"}:
                    self.findings[fid].status = FindingStatus.VERIFIED.value
        else:
            self.passthrough_event_count += 1

        self.revision = seq
        self.head_hash = ehash


# ---------------------------------------------------------------------------
# Incremental Tail-Replay Cache keyed by (ledger_path, file_len, head_hash)
# ---------------------------------------------------------------------------

_CACHE_LOCK = threading.Lock()
_STATE_CACHE: Dict[str, Tuple[int, str, CaseState]] = {}
_MAX_CACHE_ENTRIES = 32


def get_cached_state(ledger_path: Path, file_len: int) -> Optional[Tuple[int, str, CaseState]]:
    key = str(ledger_path.resolve())
    with _CACHE_LOCK:
        hit = _STATE_CACHE.get(key)
        if hit is None:
            return None
        cached_len, cached_head, cached_state = hit
        if cached_len <= file_len:
            return cached_len, cached_head, copy.deepcopy(cached_state)
        return None


def put_cached_state(ledger_path: Path, file_len: int, head_hash: str, state: CaseState) -> None:
    key = str(ledger_path.resolve())
    with _CACHE_LOCK:
        if len(_STATE_CACHE) >= _MAX_CACHE_ENTRIES and key not in _STATE_CACHE:
            oldest_key = next(iter(_STATE_CACHE))
            _STATE_CACHE.pop(oldest_key, None)
        _STATE_CACHE[key] = (file_len, head_hash, copy.deepcopy(state))


def invalidate_cached_state(ledger_path: Path) -> None:
    key = str(ledger_path.resolve())
    with _CACHE_LOCK:
        _STATE_CACHE.pop(key, None)
