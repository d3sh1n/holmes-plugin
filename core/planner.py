"""Holmes 4th-gen dynamic cognitive planner, 6-Band scheduler, IDS/VoI ranker,
bounded backward missing-subgoal engine (`k <= 2`), and evidence-aware StallGuard.

Pure Python 3.10+ stdlib port of `holmes-v4` cognitive scheduling invariants:
- Strict 6-Band priority hierarchy (`Band 0..=5`) + Worker role priority/prefix clamp
- Strongly-typed `PrerequisiteSet` satisfaction with disjoint `request_signer` vs `cipher_info_leak`
  and authorized single-hop `CrossOriginTrustEdge` propagation (`expected_yields` NEVER satisfied)
- Bounded `k <= 2` backward missing-subgoal projection (`gamma = 0.75`, `d=2 -> 0.5625`),
  `sink_id`-deduplicated and clamped to `0..=30`
- IDS/VoI frontier score that NEVER penalizes `401/403` AuthWall endpoints and boosts
  cracked outer-gate sibling intents (`2.5x`)
- Evidence-aware `StallGuard` crediting verified findings, new coverage, verified capabilities,
  and evidence-backed `Refuted` hypotheses.
"""

from __future__ import annotations

import copy
import json
import math
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

from .ledger.blake3_pure import blake3_hex
from .models import (
    ActorRole,
    CapabilityContract,
    CapabilityFamily,
    CapabilityPredicate,
    CapabilityVerificationStage,
    CapabilityYieldSpec,
    EndpointSignal,
    GapStatus,
    GoalStatus,
    HypothesisStatus,
    Intent,
    IntentKind,
    IntentStatus,
    KernelError,
    PrerequisiteSet,
    System1IntentOrigin,
    TacticalPhase,
    TargetScope,
    capability_matches,
    contract_satisfies_predicate,
    is_target_scoped_capability,
    normalize_origin_str,
    scope_directly_covers_target,
    single_hop_trust_edge_allows,
)
from .state_fold import CaseState

BACKWARD_DISCOUNT_GAMMA = 0.75
BACKWARD_DISCOUNT_MAX_DELTA = 30
WORKER_MAX_PRIORITY = 140
LEAD_MAX_PRIORITY = 260

_RESERVED_KERNEL_INTENT_PREFIXES = (
    "int-e25-reprobe-",
    "int-autochain-",
    "int-cap-unlock-",
    "int-seed-",
    "int-origin-baseline-",
    "int-completion-sweep-",
)

# 2-hop upstream precursor families (`backward_subgoals.rs`):
# When a high-value consumer needs family X and no direct verified capability exists,
# these upstream families can unlock synthesis of X at hop distance d = 2.
_UPSTREAM_PRECURSOR_FAMILIES: Dict[str, Tuple[str, ...]] = {
    "request_signer": ("cipher_info_leak", "arbitrary_file_read"),
    "admin_privilege": ("auth_session", "cross_tenant_state_write", "sql_injection"),
    "cross_tenant_state_write": ("auth_session", "request_signer"),
    "ssrf_pivot": ("auth_session", "path_normalization_bypass"),
    "workflow_handle": ("auth_session",),
}

_HIGH_IMPACT_RISK_AREAS: Dict[str, float] = {
    "cmdi": 1.35,
    "rce": 1.35,
    "sqli": 1.30,
    "ssrf": 1.25,
    "authn_session": 1.25,
    "idor_bac": 1.20,
    "privilege_escalation": 1.25,
    "business_logic": 1.20,
    "mass_assignment": 1.15,
    "path_traversal": 1.15,
    "file_upload": 1.15,
    "crypto_protocol": 1.10,
    "xss": 1.00,
    "info_leak": 0.90,
    "cors_misconfig": 0.85,
}


# ---------------------------------------------------------------------------
# Role Guard & 6-Band Priority Classification
# ---------------------------------------------------------------------------

def clamp_campaign_role_intent_priority(actor_role: str, priority: int) -> int:
    """Clamp requested Intent priority according to actor role authority."""
    role = (actor_role or ActorRole.WORKER.value).strip().lower()
    prio = int(priority)
    if role == ActorRole.OPERATOR.value:
        return max(0, min(500, prio))
    if role in {ActorRole.LEAD.value, ActorRole.STRATEGIST.value, ActorRole.RUNTIME.value}:
        return max(0, min(LEAD_MAX_PRIORITY, prio))
    if role in {ActorRole.VERIFIER.value, ActorRole.CURATOR.value}:
        return max(0, min(180, prio))
    # Workers cannot inject Band-0 P0 directives or hijack Lead/Strategist priorities
    return max(0, min(WORKER_MAX_PRIORITY, prio))


def guard_intent_upsert(
    intent: Intent,
    actor_role: str,
    existing: Optional[Intent] = None,
) -> Intent:
    """Enforce Worker/Role write guardrails before appending `intent_upserted`."""
    role = (actor_role or ActorRole.WORKER.value).strip().lower()
    sanitized = copy.deepcopy(intent)

    if role == ActorRole.WORKER.value:
        if existing is None:
            for pref in _RESERVED_KERNEL_INTENT_PREFIXES:
                if sanitized.id.startswith(pref):
                    raise KernelError(
                        f"worker role cannot forge reserved kernel intent id prefix: {sanitized.id!r}"
                    )
            if sanitized.system1_origin is not None:
                raise KernelError("worker role cannot forge kernel-stamped system1_origin")
        else:
            # Preserve immutable kernel stamps on worker updates
            sanitized.system1_origin = existing.system1_origin
            if existing.parked_by_guard and not sanitized.parked_by_guard:
                raise KernelError(
                    f"worker role cannot clear parked_by_guard on stalled intent '{sanitized.id}'"
                )
        sanitized.priority = clamp_campaign_role_intent_priority(role, sanitized.priority)
        if existing is None and sanitized.created_by_role is None:
            sanitized.created_by_role = ActorRole.WORKER.value
    else:
        sanitized.priority = clamp_campaign_role_intent_priority(role, sanitized.priority)
        if existing is None and sanitized.created_by_role is None:
            sanitized.created_by_role = role

    sanitized.validate()
    return sanitized


def _has_verified_non_auth_contract_or_primitive(state: CaseState, intent: Intent) -> bool:
    for pid in intent.source_primitive_ids:
        cc = state.capability_contracts.get(pid)
        if (
            cc is not None
            and cc.verified
            and cc.effective_stage() == CapabilityVerificationStage.VERIFIED.value
            and cc.family.family != "auth_session"
        ):
            return True
        prim = state.primitives.get(pid)
        if (
            prim is not None
            and prim.verified
            and not prim.invalidated
            and not capability_matches(prim.kind, "auth_session")
        ):
            return True
    return False


def intent_priority_band(state: CaseState, intent: Intent) -> int:
    """Classify an `Intent` into Holmes V4's strict 6-Band priority hierarchy (`0..=5`).

    - Band 0: P0 Operator/Lead command (`priority >= 260`, non-worker) or `int-e25-reprobe-*`
    - Band 1: Compositional unlock / auto-chain (`int-autochain-*`, `int-cap-unlock-*`,
              `verified_bypass_chain`, `kernel_auto_bridged_gap_chain`, `capability_unlock_strike`,
              or `chain` intent backed by a verified non-`auth_session` capability)
    - Band 2: Tier-0 seed recon / origin baseline (`int-seed-*`, `int-origin-baseline-*`,
              `tier0_seed_recon`, `epoch_surface_recon`)
    - Band 3: Core impact (`deep_strike`, `deep_dive`, `verify`, `chain`, `probe_synthesis`)
    - Band 4: Breadth mapping / perimeter hygiene (`module_map`, `explore`, `phase3_perimeter_hygiene`)
    - Band 5: Completion sweeps & low-priority fast settlement (`int-completion-sweep-*`,
              `completion_sweep`, or `fast_settlement_only && priority <= 45`)
    """
    iid = intent.id
    s1 = (intent.system1_origin or "").strip().lower()
    creator = (intent.created_by_role or "").strip().lower()

    # Band 0: P0 Operator/Lead direct command or E25 verification reprobe
    if iid.startswith("int-e25-reprobe-"):
        return 0
    if intent.priority >= 260 and creator != ActorRole.WORKER.value:
        return 0

    # Band 1: Verified capability unlock & compositional chaining
    if (
        iid.startswith("int-autochain-")
        or iid.startswith("int-cap-unlock-")
        or s1
        in {
            System1IntentOrigin.VERIFIED_BYPASS_CHAIN.value,
            System1IntentOrigin.KERNEL_AUTO_BRIDGED_GAP_CHAIN.value,
            System1IntentOrigin.CAPABILITY_UNLOCK_STRIKE.value,
        }
    ):
        return 1
    if intent.kind == IntentKind.CHAIN.value and _has_verified_non_auth_contract_or_primitive(
        state, intent
    ):
        return 1

    # Band 2: Tier-0 seed recon & baseline calibration
    if (
        iid.startswith("int-seed-")
        or iid.startswith("int-origin-baseline-")
        or s1
        in {
            System1IntentOrigin.TIER0_SEED_RECON.value,
            System1IntentOrigin.EPOCH_SURFACE_RECON.value,
        }
    ):
        return 2

    # Band 5: Completion sweep & low-priority fast settlement
    if (
        iid.startswith("int-completion-sweep-")
        or s1 == System1IntentOrigin.COMPLETION_SWEEP.value
        or (intent.fast_settlement_only and intent.priority <= 45)
    ):
        return 5

    # Band 4: Perimeter hygiene or pure breadth mapping/exploration
    if intent.tactical_phase == TacticalPhase.PHASE3_PERIMETER_HYGIENE.value:
        return 4
    if intent.kind in {IntentKind.MODULE_MAP.value, IntentKind.EXPLORE.value}:
        return 4

    # Band 3: Core impact execution
    return 3


# ---------------------------------------------------------------------------
# Typed Prerequisite Satisfaction & Claimability
# ---------------------------------------------------------------------------

def is_prerequisite_satisfied(
    state: CaseState,
    prereq: Optional[PrerequisiteSet],
    *,
    consumer_target: Optional[str] = None,
    now_ms: int = 0,
) -> Tuple[bool, List[CapabilityPredicate]]:
    """Evaluate a conjunctive `PrerequisiteSet` strictly against verified `CapabilityContract`s.

    `Intent.expected_yields` is NEVER considered satisfied here.
    Returns `(is_all_satisfied, missing_predicates)`.
    """
    if prereq is None or prereq.is_empty():
        return True, []

    missing: List[CapabilityPredicate] = []
    for pred in prereq.all_of:
        satisfied = False
        for pid, cc in state.capability_contracts.items():
            prim = state.primitives.get(pid)
            if prim is not None and prim.invalidated:
                continue
            if contract_satisfies_predicate(
                cc,
                pred,
                consumer_target=consumer_target,
                trust_edges=state.trust_edges,
                targets=state.targets,
                current_epoch=state.credential_epoch,
                now_ms=now_ms,
            ):
                satisfied = True
                break
        if not satisfied:
            missing.append(pred)
    return (len(missing) == 0), missing


def _legacy_capability_satisfied(
    state: CaseState,
    required_capability: str,
    consumer_target: Optional[str],
    now_ms: int = 0,
) -> bool:
    req = (required_capability or "").strip()
    if not req:
        return True
    req_fam = CapabilityFamily.parse(req)
    # 1. Check typed verified contracts first
    for pid, cc in state.capability_contracts.items():
        prim = state.primitives.get(pid)
        if prim is not None and prim.invalidated:
            continue
        if contract_satisfies_predicate(
            cc,
            CapabilityPredicate(family=req_fam, require_verified=True),
            consumer_target=consumer_target,
            trust_edges=state.trust_edges,
            targets=state.targets,
            current_epoch=state.credential_epoch,
            now_ms=now_ms,
        ):
            return True

    # 2. Fall back to non-widening legacy verified Primitive matching
    needs_scope = is_target_scoped_capability(req)
    ct = (consumer_target or "").strip()
    for prim in state.primitives.values():
        if not prim.verified or prim.invalidated:
            continue
        # If this primitive has a strict typed contract bound, do not bypass its typed check
        if prim.id in state.capability_contracts:
            continue
        if not capability_matches(prim.kind, req):
            continue
        if not needs_scope or not ct or ct == "*":
            return True
        p_scope = TargetScope.legacy_target_string(prim.target)
        if scope_directly_covers_target(p_scope, ct):
            return True
        if single_hop_trust_edge_allows(
            CapabilityFamily.parse(prim.kind),
            p_scope,
            ct,
            state.trust_edges,
            state.targets,
        ):
            return True
    return False


def is_intent_claimable_open(
    state: CaseState,
    intent: Intent,
    *,
    now_ms: int = 0,
) -> Tuple[bool, Optional[str]]:
    """Determine if `intent` is currently claimable for Worker execution."""
    if intent.status != IntentStatus.OPEN.value:
        return False, f"status_not_open:{intent.status}"
    if intent.parked_by_guard:
        return False, "parked_by_guard"

    # Closed hypothesis check
    if intent.hypothesis_id and intent.hypothesis_id in state.hypotheses:
        hyp = state.hypotheses[intent.hypothesis_id]
        if hyp.status in {
            HypothesisStatus.SUPPORTED.value,
            HypothesisStatus.REFUTED.value,
            HypothesisStatus.DEAD_END.value,
        }:
            return False, f"hypothesis_closed:{hyp.id}:{hyp.status}"

    # Dead-end fingerprint check
    dead_keys = {intent.id}
    if intent.domain_cell:
        dead_keys.add(intent.domain_cell)
    if intent.target and intent.risk_area:
        dead_keys.add(f"{intent.target}#{intent.risk_area}")
    for dk in dead_keys:
        if dk in state.dead_ends:
            return False, f"dead_end:{dk}"

    # Hard topological DAG dependencies
    for dep_id in intent.depends_on_intent_ids:
        dep = state.intents.get(dep_id)
        if dep is None or dep.status != IntentStatus.COMPLETED.value:
            return False, f"unmet_dag_dependency:{dep_id}"

    # Typed conjunctive PrerequisiteSet
    if intent.prerequisites is not None and not intent.prerequisites.is_empty():
        ok, missing = is_prerequisite_satisfied(
            state, intent.prerequisites, consumer_target=intent.target, now_ms=now_ms
        )
        if not ok:
            fams = ",".join(p.family.canonical_key() for p in missing)
            return False, f"unmet_prerequisites:{fams}"

    # Legacy required_capabilities
    for req_cap in intent.required_capabilities:
        if not _legacy_capability_satisfied(state, req_cap, intent.target, now_ms=now_ms):
            return False, f"unmet_capability:{req_cap}"

    return True, None


# ---------------------------------------------------------------------------
# Bounded `k <= 2` Backward Missing-Subgoal Projection & Scheduling Discount
# ---------------------------------------------------------------------------

def compute_capability_context_fingerprint(
    family: CapabilityFamily,
    target_scope: Optional[TargetScope],
    fallback_target: Optional[str],
    attributes: Dict[str, str],
    credential_epoch: int,
) -> str:
    """24-hex BLAKE3 fingerprint matching `holmes-kernel::capability::compute_capability_context_fingerprint`."""
    parts = [b"holmes-cap-ctx-fp-v462\0"]
    parts.append(
        json.dumps(family.to_dict(), ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    )
    parts.append(b"\0")
    if target_scope is not None:
        parts.append(
            json.dumps(target_scope.to_dict(), ensure_ascii=False, separators=(",", ":")).encode(
                "utf-8"
            )
        )
    elif fallback_target:
        parts.append(normalize_origin_str(fallback_target).encode("utf-8"))
    parts.append(b"\0")
    for k in sorted(attributes.keys()):
        parts.append(f"{k.strip()}={attributes[k].strip()}\n".encode("utf-8"))
    parts.append(b"\0")
    parts.append(int(credential_epoch).to_bytes(8, "little", signed=False))
    return blake3_hex(b"".join(parts))[:24]


def _yield_matches_predicate(
    yield_spec: CapabilityYieldSpec,
    producer_target: Optional[str],
    pred: CapabilityPredicate,
    consumer_target: Optional[str],
    trust_edges: Dict[str, Any],
    targets: Dict[str, Dict[str, Any]],
) -> bool:
    """Check whether a candidate producer's `expected_yield` can plausibly produce `pred`."""
    if yield_spec.family.canonical_key() != pred.family.canonical_key():
        return False
    for k, want_v in pred.required_attributes.items():
        got_v = yield_spec.attributes.get(k)
        if got_v is None or got_v.strip() != want_v.strip():
            return False

    eff_scope = yield_spec.target_scope
    if eff_scope is None and producer_target and producer_target.strip() not in {"", "*"}:
        if producer_target.startswith(("http://", "https://")):
            eff_scope = TargetScope.exact_origin(producer_target)
        else:
            eff_scope = TargetScope.legacy_target_string(producer_target)

    if eff_scope is None:
        return True

    def _covers(target_str: str) -> bool:
        if scope_directly_covers_target(eff_scope, target_str):
            return True
        return single_hop_trust_edge_allows(
            yield_spec.family, eff_scope, target_str, trust_edges, targets
        )

    if pred.target_scope is not None:
        ps = pred.target_scope
        if ps.scope_kind == "exact_origin":
            return _covers((ps.origin or "") + (ps.path_prefix or ""))
        if ps.scope_kind == "origin_set":
            return bool(ps.origins) and all(_covers(o) for o in ps.origins)
        if ps.scope_kind == "internal_host_or_cidr":
            return _covers(ps.target or "")
        return _covers(ps.raw_target or "")

    if consumer_target and consumer_target.strip() not in {"", "*"}:
        return _covers(consumer_target.strip())
    return True


@dataclass
class MissingSubgoal:
    sink_id: str
    sink_priority: int
    predicate: CapabilityPredicate
    consumer_target: Optional[str]
    hop_distance: int
    context_fingerprint: str
    active_producer_ids: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "sink_id": self.sink_id,
            "sink_priority": self.sink_priority,
            "predicate": self.predicate.to_dict(),
            "consumer_target": self.consumer_target,
            "hop_distance": self.hop_distance,
            "context_fingerprint": self.context_fingerprint,
            "active_producer_ids": list(self.active_producer_ids),
        }


def _find_active_producers(
    state: CaseState,
    pred: CapabilityPredicate,
    consumer_target: Optional[str],
    exclude_ids: Set[str],
) -> List[str]:
    producers: List[str] = []
    for iid in sorted(state.intents):
        if iid in exclude_ids:
            continue
        cand = state.intents[iid]
        if cand.status not in {IntentStatus.OPEN.value, IntentStatus.CLAIMED.value}:
            continue
        if cand.parked_by_guard:
            continue
        for ys in cand.expected_yields:
            if _yield_matches_predicate(
                ys,
                cand.target,
                pred,
                consumer_target,
                state.trust_edges,
                state.targets,
            ):
                producers.append(iid)
                break
    return producers


def project_backward_missing_subgoals(
    state: CaseState,
    *,
    now_ms: int = 0,
) -> List[MissingSubgoal]:
    """Project bounded `k <= 2` backward missing subgoals from blocked high-value consumers.

    - Hop 1 (`d = 1`): Direct unsatisfied `CapabilityPredicate` on a blocked Intent or Open Gap.
    - Hop 2 (`d = 2`): Either (a) an unsatisfied prerequisite on a `hop = 1` producer Intent,
      or (b) an unsatisfied domain precursor family (e.g., `cipher_info_leak -> request_signer`,
      `auth_session -> admin_privilege`).
    """
    dedup: Dict[Tuple[str, str], MissingSubgoal] = {}

    def _register(sub: MissingSubgoal) -> None:
        key = (sub.sink_id, sub.context_fingerprint)
        prev = dedup.get(key)
        if prev is None or sub.hop_distance < prev.hop_distance:
            dedup[key] = sub
        elif prev.hop_distance == sub.hop_distance:
            merged_prods = sorted(set(prev.active_producer_ids) | set(sub.active_producer_ids))
            prev.active_producer_ids = merged_prods

    def _expand_predicate(
        sink_id: str,
        sink_priority: int,
        pred: CapabilityPredicate,
        consumer_target: Optional[str],
    ) -> None:
        fp1 = compute_capability_context_fingerprint(
            pred.family,
            pred.target_scope,
            consumer_target,
            pred.required_attributes,
            state.credential_epoch,
        )
        prods1 = _find_active_producers(state, pred, consumer_target, exclude_ids={sink_id})
        _register(
            MissingSubgoal(
                sink_id=sink_id,
                sink_priority=sink_priority,
                predicate=pred,
                consumer_target=consumer_target,
                hop_distance=1,
                context_fingerprint=fp1,
                active_producer_ids=prods1,
            )
        )

        # Hop 2 (a): If any hop-1 producer intent is itself blocked by typed prerequisites
        for pid in prods1:
            p_intent = state.intents.get(pid)
            if p_intent is None or p_intent.prerequisites is None or p_intent.prerequisites.is_empty():
                continue
            ok2, missing2 = is_prerequisite_satisfied(
                state,
                p_intent.prerequisites,
                consumer_target=p_intent.target or consumer_target,
                now_ms=now_ms,
            )
            if not ok2:
                for pred2 in missing2:
                    t2 = p_intent.target or consumer_target
                    fp2 = compute_capability_context_fingerprint(
                        pred2.family,
                        pred2.target_scope,
                        t2,
                        pred2.required_attributes,
                        state.credential_epoch,
                    )
                    prods2 = _find_active_producers(
                        state, pred2, t2, exclude_ids={sink_id, pid}
                    )
                    _register(
                        MissingSubgoal(
                            sink_id=sink_id,
                            sink_priority=sink_priority,
                            predicate=pred2,
                            consumer_target=t2,
                            hop_distance=2,
                            context_fingerprint=fp2,
                            active_producer_ids=prods2,
                        )
                    )

        # Hop 2 (b): Upstream domain precursor families (e.g. cipher_info_leak -> request_signer)
        precursors = _UPSTREAM_PRECURSOR_FAMILIES.get(pred.family.family, ())
        for pre_fam_name in precursors:
            pre_pred = CapabilityPredicate(
                family=CapabilityFamily(family=pre_fam_name),
                target_scope=pred.target_scope,
                required_attributes={},
                require_verified=True,
            )
            # Only project precursor if not already satisfied on the target
            pre_ok, _ = is_prerequisite_satisfied(
                state,
                PrerequisiteSet(all_of=[pre_pred]),
                consumer_target=consumer_target,
                now_ms=now_ms,
            )
            if pre_ok:
                continue
            fp2 = compute_capability_context_fingerprint(
                pre_pred.family,
                pre_pred.target_scope,
                consumer_target,
                pre_pred.required_attributes,
                state.credential_epoch,
            )
            prods2 = _find_active_producers(
                state, pre_pred, consumer_target, exclude_ids={sink_id}
            )
            _register(
                MissingSubgoal(
                    sink_id=sink_id,
                    sink_priority=sink_priority,
                    predicate=pre_pred,
                    consumer_target=consumer_target,
                    hop_distance=2,
                    context_fingerprint=fp2,
                    active_producer_ids=prods2,
                )
            )

    # 1. Scan blocked non-terminal Intents
    for iid in sorted(state.intents):
        it = state.intents[iid]
        if it.status not in {IntentStatus.OPEN.value, IntentStatus.PARKED.value}:
            continue
        if it.parked_by_guard:
            continue
        # Skip intents whose bound hypothesis is already closed
        if it.hypothesis_id and it.hypothesis_id in state.hypotheses:
            if state.hypotheses[it.hypothesis_id].status in {
                HypothesisStatus.SUPPORTED.value,
                HypothesisStatus.REFUTED.value,
                HypothesisStatus.DEAD_END.value,
            }:
                continue
        if it.prerequisites is not None and not it.prerequisites.is_empty():
            ok, missing = is_prerequisite_satisfied(
                state, it.prerequisites, consumer_target=it.target, now_ms=now_ms
            )
            if not ok:
                for pred in missing:
                    _expand_predicate(it.id, max(it.priority, 100), pred, it.target)
        for req_cap in it.required_capabilities:
            if not _legacy_capability_satisfied(state, req_cap, it.target, now_ms=now_ms):
                pred = CapabilityPredicate(
                    family=CapabilityFamily.parse(req_cap),
                    target_scope=(
                        TargetScope.exact_origin(it.target)
                        if it.target and it.target.startswith(("http://", "https://"))
                        else None
                    ),
                    require_verified=True,
                )
                _expand_predicate(it.id, max(it.priority, 100), pred, it.target)

    # 2. Scan open Gaps
    for gid in sorted(state.gaps):
        gap = state.gaps[gid]
        if gap.status != GapStatus.OPEN.value:
            continue
        gap_prereq = state.gap_prerequisites.get(gid)
        if gap_prereq is not None and not gap_prereq.is_empty():
            ok, missing = is_prerequisite_satisfied(
                state, gap_prereq, consumer_target=gap.target, now_ms=now_ms
            )
            if not ok:
                for pred in missing:
                    _expand_predicate(gap.id, 160, pred, gap.target)
        elif not _legacy_capability_satisfied(
            state, gap.required_capability, gap.target, now_ms=now_ms
        ):
            pred = CapabilityPredicate(
                family=CapabilityFamily.parse(gap.required_capability),
                target_scope=(
                    TargetScope.exact_origin(gap.target)
                    if gap.target and gap.target.startswith(("http://", "https://"))
                    else None
                ),
                require_verified=True,
            )
            _expand_predicate(gap.id, 150, pred, gap.target)

    result = list(dedup.values())
    result.sort(key=lambda s: (s.hop_distance, -s.sink_priority, s.sink_id, s.context_fingerprint))
    return result


def compute_backward_subgoal_discount_delta(
    state: CaseState,
    intent: Intent,
    *,
    subgoals: Optional[Sequence[MissingSubgoal]] = None,
    now_ms: int = 0,
) -> int:
    """Compute bounded (`0..=30`), `sink_id`-deduplicated backward scheduling pull for `intent`.

    - Hop 1 (`d = 1`): `gamma = 0.75`
    - Hop 2 (`d = 2`): `gamma^2 = 0.5625`
    - Multiple paths / subgoals leading to the same `sink_id` are deduplicated by taking the
      maximum single contribution per `sink_id` (prevents DAG fan-in double-counting).
    """
    if intent.status not in {IntentStatus.OPEN.value, IntentStatus.CLAIMED.value}:
        return 0
    all_subgoals = (
        list(subgoals)
        if subgoals is not None
        else project_backward_missing_subgoals(state, now_ms=now_ms)
    )
    if not all_subgoals:
        return 0

    best_by_sink: Dict[str, float] = {}
    for sub in all_subgoals:
        if sub.hop_distance not in (1, 2):
            continue
        if intent.id not in sub.active_producer_ids and sub.sink_id not in intent.fills_gap_ids:
            continue
        if sub.sink_id == intent.id:
            continue
        base_pull = min(24.0, max(10.0, float(sub.sink_priority) * 0.14))
        discount = BACKWARD_DISCOUNT_GAMMA ** sub.hop_distance
        contrib = base_pull * discount
        prev = best_by_sink.get(sub.sink_id, 0.0)
        if contrib > prev:
            best_by_sink[sub.sink_id] = contrib

    raw_total = int(round(sum(best_by_sink.values())))
    return max(0, min(BACKWARD_DISCOUNT_MAX_DELTA, raw_total))


def format_backward_subgoals_hint(subgoals: Sequence[MissingSubgoal], max_items: int = 8) -> str:
    """Render concise `[BACKWARD SEARCH MISSING SUBGOALS]` guidance for Lead/Strategist prompts."""
    if not subgoals:
        return ""
    lines = ["[BACKWARD SEARCH MISSING SUBGOALS]"]
    for sub in list(subgoals)[:max_items]:
        fam = sub.predicate.family.canonical_key()
        attrs = (
            " " + ",".join(f"{k}={v}" for k, v in sorted(sub.predicate.required_attributes.items()))
            if sub.predicate.required_attributes
            else ""
        )
        prods = ",".join(sub.active_producer_ids[:4]) if sub.active_producer_ids else "NONE(needs_spawn)"
        lines.append(
            f"- hop={sub.hop_distance} sink={sub.sink_id}(prio={sub.sink_priority}) "
            f"needs={fam}{attrs} target={sub.consumer_target or '*'} "
            f"fp={sub.context_fingerprint[:10]} producers={prods}"
        )
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# IDS / VoI Frontier Scoring & Ranking
# ---------------------------------------------------------------------------

@dataclass
class FrontierScoreBreakdown:
    intent_id: str
    band: int
    total_score: float
    base_priority: int
    goal_weight: float
    unlock_weight: float
    realizability: float
    impact_mean: float
    ucb_exploration: float
    dataflow_lead_bonus: float
    workflow_bonus: float
    backward_discount_delta: int
    claimable: bool
    blocked_reason: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "intent_id": self.intent_id,
            "band": self.band,
            "total_score": round(self.total_score, 3),
            "base_priority": self.base_priority,
            "goal_weight": round(self.goal_weight, 3),
            "unlock_weight": round(self.unlock_weight, 3),
            "realizability": round(self.realizability, 3),
            "impact_mean": round(self.impact_mean, 3),
            "ucb_exploration": round(self.ucb_exploration, 3),
            "dataflow_lead_bonus": round(self.dataflow_lead_bonus, 3),
            "workflow_bonus": round(self.workflow_bonus, 3),
            "backward_discount_delta": self.backward_discount_delta,
            "claimable": self.claimable,
            "blocked_reason": self.blocked_reason,
        }


def _compute_realizability(state: CaseState, intent: Intent) -> float:
    """Compute realizability multiplier `rho_real`.

    HARD INVARIANTS:
    1. NEVER penalizes `401` / `403` AuthWall surfaces (`rho_real >= 1.0`).
    2. When the intent's origin has a cracked outer gate in `state.outer_gate_classes`,
       sibling intents on that origin receive a `2.5x` realizability boost!
    """
    rho = 1.0
    target = (intent.target or "").strip()
    target_orig = normalize_origin_str(target) if target else ""

    # Check outer-gate crack boost (2.5x for sibling intents on cracked origin)
    if target_orig and state.outer_gate_classes.get(target_orig):
        rho *= 2.5

    # Inspect surface observations without EVER penalizing 401/403 AuthWall
    if target:
        matched_obs: List[Dict[str, Any]] = []
        for (sk, _method), items in state.method_wire_index.items():
            if sk == target or (target_orig and sk.startswith(target_orig)):
                matched_obs.extend(items)
        if matched_obs:
            has_auth_wall = any(
                o.get("status") in {401, 403} or o.get("signal") == EndpointSignal.AUTH_WALL.value
                for o in matched_obs
            )
            has_live_non_404 = any(
                (o.get("status") not in {404, 410, None})
                and o.get("signal")
                not in {EndpointSignal.NOT_FOUND.value, EndpointSignal.SOFT404.value}
                for o in matched_obs
            )
            if has_auth_wall:
                # AuthWall is a real protected surface — never penalize!
                rho = max(rho, 1.0)
            elif not has_live_non_404:
                # Pure 404 / soft-404 surface with no auth wall
                rho *= 0.45

    # Mild decay only after repeated fruitless attempts on the same intent
    if intent.attempt_count >= 3:
        rho *= max(0.35, 1.0 - 0.15 * (intent.attempt_count - 2))
    return rho


def ids_frontier_score(
    state: CaseState,
    intent: Intent,
    *,
    subgoals: Optional[Sequence[MissingSubgoal]] = None,
    now_ms: int = 0,
) -> FrontierScoreBreakdown:
    """Compute Holmes 4th-gen IDS/VoI frontier score and breakdown for a single `Intent`."""
    band = intent_priority_band(state, intent)
    claimable, blocked_reason = is_intent_claimable_open(state, intent, now_ms=now_ms)

    # 1. Goal weight (omega_goal)
    goal_weight = 1.0
    if intent.goal_id and intent.goal_id in state.goals:
        goal = state.goals[intent.goal_id]
        if goal.status in {GoalStatus.OPEN.value, GoalStatus.IN_PROGRESS.value}:
            goal_weight = 1.0 + min(0.8, max(0.0, goal.priority / 300.0))
    if intent.target and state.focus_targets:
        t_norm = normalize_origin_str(intent.target)
        if any(
            ft == intent.target or normalize_origin_str(ft) == t_norm
            for ft in state.focus_targets
        ):
            goal_weight *= 1.25

    # 2. Unlock weight (omega_unlock): downstream DAG dependents + open Gap bridging
    dependents = sum(
        1
        for other in state.intents.values()
        if not IntentStatus(other.status).is_terminal()
        and intent.id in other.depends_on_intent_ids
    )
    open_gaps_filled = sum(
        1
        for gid in intent.fills_gap_ids
        if gid in state.gaps and state.gaps[gid].status == GapStatus.OPEN.value
    )
    unlock_weight = 1.0 + min(0.9, 0.25 * dependents + 0.35 * open_gaps_filled)

    # 3. Realizability (rho_real): never penalizes 401/403; 2.5x boost on cracked outer gate
    rho_real = _compute_realizability(state, intent)

    # 4. Impact mean (mu_impact)
    risk_key = (intent.risk_area or "").strip().lower().replace("-", "_")
    mu_impact = _HIGH_IMPACT_RISK_AREAS.get(risk_key, 1.0)
    if intent.kind in {IntentKind.DEEP_STRIKE.value, IntentKind.CHAIN.value, IntentKind.VERIFY.value}:
        mu_impact *= 1.15
    elif intent.kind in {IntentKind.EXPLORE.value, IntentKind.MODULE_MAP.value}:
        mu_impact *= 0.90
    if intent.hypothesis_id and intent.hypothesis_id in state.hypotheses:
        if state.hypotheses[intent.hypothesis_id].deep_required:
            mu_impact *= 1.25

    # 5. UCB exploration bonus
    total_attempts = sum(it.attempt_count for it in state.intents.values()) + len(state.attempts)
    ucb = 12.0 * math.sqrt(math.log(total_attempts + 2.0) / float(intent.attempt_count + 1))

    # 6. Dataflow (mass-assignment untested write fields) & AnomalyLead bonus
    target_orig = normalize_origin_str(intent.target or "") if intent.target else ""
    dataflow_bonus = 0.0
    if target_orig:
        untested = state.dataflow.mass_assignment_candidates(target_orig)
        if untested:
            dataflow_bonus += min(15.0, 3.0 * len(untested))
        lead_hits = sum(
            1
            for lead in state.anomaly_leads.values()
            if normalize_origin_str(lead.target) == target_orig or lead.target == intent.target
        )
        if lead_hits:
            dataflow_bonus += min(18.0, 6.0 * lead_hits)

    # 7. Workflow state-machine perturbation bonus
    workflow_bonus = 0.0
    if state.workflow_graphs:
        for wg in state.workflow_graphs.values():
            if wg.transitions or wg.invariants:
                if (intent.risk_area or "").lower() in {"business_logic", "idor_bac", "workflow"} or (
                    intent.kind in {IntentKind.DEEP_STRIKE.value, IntentKind.DEEP_DIVE.value}
                ):
                    workflow_bonus = min(15.0, 5.0 * len(wg.invariants) + 2.0 * len(wg.transitions))
                    break

    # 8. Bounded `k <= 2` backward subgoal discount delta (`0..=30`, `sink_id`-deduplicated)
    backward_delta = compute_backward_subgoal_discount_delta(
        state, intent, subgoals=subgoals, now_ms=now_ms
    )

    core_voi = (
        max(10.0, float(intent.priority)) * goal_weight * unlock_weight * rho_real * mu_impact
    )
    total_score = core_voi + ucb + dataflow_bonus + workflow_bonus + float(backward_delta)

    return FrontierScoreBreakdown(
        intent_id=intent.id,
        band=band,
        total_score=total_score,
        base_priority=intent.priority,
        goal_weight=goal_weight,
        unlock_weight=unlock_weight,
        realizability=rho_real,
        impact_mean=mu_impact,
        ucb_exploration=ucb,
        dataflow_lead_bonus=dataflow_bonus,
        workflow_bonus=workflow_bonus,
        backward_discount_delta=backward_delta,
        claimable=claimable,
        blocked_reason=blocked_reason,
    )


def rank_frontier(
    state: CaseState,
    *,
    now_ms: int = 0,
    include_unclaimable: bool = False,
) -> List[FrontierScoreBreakdown]:
    """Rank frontier intents strictly by `(6-Band ASC, IDS/VoI score DESC, priority DESC, id ASC)`."""
    subgoals = project_backward_missing_subgoals(state, now_ms=now_ms)
    scored: List[FrontierScoreBreakdown] = []
    for intent in state.intents.values():
        if IntentStatus(intent.status).is_terminal():
            continue
        bd = ids_frontier_score(state, intent, subgoals=subgoals, now_ms=now_ms)
        if not include_unclaimable and not bd.claimable:
            continue
        scored.append(bd)

    scored.sort(key=lambda b: (b.band, -b.total_score, -b.base_priority, b.intent_id))
    return scored


# ---------------------------------------------------------------------------
# Evidence-Aware StallGuard
# ---------------------------------------------------------------------------

@dataclass
class StallGuardStatus:
    stalled: bool
    consecutive_zero_yield: int
    threshold: int
    progress_signals: Dict[str, int]
    reason: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "stalled": self.stalled,
            "consecutive_zero_yield": self.consecutive_zero_yield,
            "threshold": self.threshold,
            "progress_signals": dict(self.progress_signals),
            "reason": self.reason,
        }


def evaluate_stall_guard(
    state: CaseState,
    *,
    threshold: int = 3,
) -> StallGuardStatus:
    """Evaluate case-level `StallGuard` without penalizing genuine scientific progress.

    Progress signals that reset the consecutive zero-yield counter:
    1. Confirmed/verified finding (`finding_verified_revisions`)
    2. New empirical risk coverage (`coverage_progress_revisions` / `coverage_progress`)
    3. New verified capability or primitive (`verified_capability_revisions`)
    4. Evidence-backed `Refuted` hypothesis (`refuted_hypothesis_revisions`)
    """
    progress_revs: Set[int] = (
        set(state.finding_verified_revisions)
        | set(state.coverage_progress_revisions)
        | set(state.verified_capability_revisions)
        | set(state.refuted_hypothesis_revisions)
    )
    signals = {
        "verified_findings": len(state.finding_verified_revisions),
        "coverage_updates": len(state.coverage_progress_revisions),
        "verified_capabilities": len(state.verified_capability_revisions),
        "refuted_hypotheses": len(state.refuted_hypothesis_revisions),
    }

    history = state.attempt_history
    if not history:
        return StallGuardStatus(
            stalled=False,
            consecutive_zero_yield=0,
            threshold=threshold,
            progress_signals=signals,
            reason="no settled attempts yet",
        )

    consecutive = 0
    prev_rev = 0
    for rec in history:
        cur_rev = int(rec.get("revision", 0))
        start_rev = int(rec.get("started_at_revision", cur_rev))
        # Progress occurring BEFORE this attempt started resets the prior streak
        if any(prev_rev < pr < start_rev for pr in progress_revs):
            consecutive = 0
        had_progress = bool(rec.get("coverage_progress")) or any(
            start_rev <= pr <= cur_rev for pr in progress_revs
        )
        verdict_kind = str(rec.get("verdict_kind") or "").lower()
        if verdict_kind == "broken":
            had_progress = True

        if had_progress:
            consecutive = 0
        else:
            consecutive += 1
        prev_rev = cur_rev

    # Any progress after the last settled attempt also resets the stall counter
    if any(pr > prev_rev for pr in progress_revs):
        consecutive = 0

    stalled = consecutive >= threshold
    if stalled:
        reason = (
            f"stall_guard tripped: {consecutive} consecutive zero-yield attempts "
            f"(threshold={threshold}) with no verified finding, coverage gain, "
            f"verified capability, or evidence-backed hypothesis refutation"
        )
    else:
        reason = (
            f"healthy: consecutive_zero_yield={consecutive}/{threshold}; "
            f"refuted_hypotheses={signals['refuted_hypotheses']}, "
            f"verified_caps={signals['verified_capabilities']}, "
            f"coverage_updates={signals['coverage_updates']}"
        )
    return StallGuardStatus(
        stalled=stalled,
        consecutive_zero_yield=consecutive,
        threshold=threshold,
        progress_signals=signals,
        reason=reason,
    )
