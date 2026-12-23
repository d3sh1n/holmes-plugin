"""Holmes-Plugin 6-facade unified dispatcher and zero-dependency `stdio` MCP Server.

Exposes all kernel capabilities through 6 high-cohesion facade tools (total JSON Schema < 4 KB):
1. `holmes_case`:       open | attach | anchor | policy | status | upgrade_v3_to_v4
2. `holmes_plan`:       frontier | upsert_goal | upsert_intent | claim | defer
3. `holmes_cognition`:  upsert_model | upsert_invariant | upsert_hypothesis |
                        upsert_workflow_graph | bind_capability | query_lens | palace_search
4. `holmes_experiment`: calibrate_baseline | batch_probe | differential_run |
                        wire_plan | ingest_exchange | save_auth
5. `holmes_settle`:     commit_settlement | settle_and_next
6. `holmes_finding`:    propose | blind_bundle | record_verification | curate_merge | report

Supports both `Content-Length` LSP/MCP header framing and newline-delimited JSON-RPC 2.0
over `stdio`, single-tree version lock handshake, and `RESUME_REQUIRED` compaction fencing.
"""

from __future__ import annotations

import copy
import json
import os
import sys
import uuid
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

# Ensure package imports work when invoked directly (`python3 -B core/mcp_server.py`)
_PLUGIN_ROOT = Path(__file__).resolve().parents[1]
if str(_PLUGIN_ROOT) not in sys.path:
    sys.path.insert(0, str(_PLUGIN_ROOT))

from core.gates import (
    build_blind_bundle,
    check_clean_room_intel_query,
    check_target_egress_gate,
    propose_finding_with_preflight,
    record_finding_verification,
)
from core.harness.holmes_harness import (
    batch_probe,
    calibrate_baseline,
    differential_run,
    execute_http_sequence,
    ingest_exchange,
    save_auth_profile,
)
from core.ledger.router import DualLedgerStore, upgrade_v3_to_v4
from core.mind_palace import (
    EpisodicCard,
    MindPalaceStore,
    collect_case_forbidden_terms,
    import_card_to_case,
)
from core.models import (
    ActorRole,
    AnomalyLead,
    Attempt,
    AttemptOutcome,
    CapabilityContract,
    CognitionNote,
    CrossOriginTrustEdge,
    DeadEnd,
    DeferredDirection,
    EvidenceLink,
    Finding,
    Gap,
    Goal,
    Hypothesis,
    Intent,
    IntentKind,
    IntentStatus,
    Invariant,
    KernelError,
    LedgerFormat,
    PrerequisiteSet,
    Primitive,
    ProductModel,
    RiskCoverageEntry,
    SurfaceProfile,
    WorkflowStateGraph,
    ensure,
    unix_millis,
)
from core.planner import (
    evaluate_stall_guard,
    format_backward_subgoals_hint,
    project_backward_missing_subgoals,
    rank_frontier,
)
from core.projections import (
    build_anchor_view,
    build_blackboard_view,
    build_scoped_context_lens,
    render_deferred_directions_section,
)
from core.report import curate_and_merge_findings, export_report, run_completion_audit
from core.state_fold import CaseState

PLUGIN_VERSION = "0.3.0"
MCP_PROTOCOL_VERSION = "2024-11-05"
INSTALL_ROOT = str(_PLUGIN_ROOT.resolve())

# ---------------------------------------------------------------------------
# Compact 6-Facade MCP Tool Schema Registry (Total < 4,096 bytes!)
# ---------------------------------------------------------------------------

def _schema(actions: List[str], extra: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    props: Dict[str, Any] = {
        "action": {"type": "string", "enum": actions},
        "case_dir": {"type": "string"},
        "known_revision": {"type": "integer"},
        "payload": {"type": "object"},
    }
    if extra:
        props.update(extra)
    return {"type": "object", "properties": props, "required": ["action", "case_dir"]}


TOOLS_SCHEMA: List[Dict[str, Any]] = [
    {
        "name": "holmes_case",
        "description": "Manage Case lifecycle (V3/V4 auto-detect), AnchorView resume, BoundaryPolicy & lossless V3->V4 upgrade.",
        "inputSchema": _schema(
            ["open", "attach", "anchor", "policy", "status", "upgrade_v3_to_v4"],
            {"dest_dir": {"type": "string"}, "ledger_format": {"type": "string"}},
        ),
    },
    {
        "name": "holmes_plan",
        "description": "6-Band VoI frontier ranking, backward missing-subgoal hints, Goal/Intent upsert, lease claim & defer.",
        "inputSchema": _schema(
            ["frontier", "upsert_goal", "upsert_intent", "claim", "defer"],
            {"intent_id": {"type": "string"}, "worker_id": {"type": "string"}},
        ),
    },
    {
        "name": "holmes_cognition",
        "description": "Versioned ProductModel/Invariant/Hypothesis/WorkflowStateGraph, capability binding, ScopedLens & MindPalace.",
        "inputSchema": _schema(
            [
                "upsert_model",
                "upsert_invariant",
                "upsert_hypothesis",
                "upsert_workflow_graph",
                "bind_capability",
                "query_lens",
                "palace_search",
            ],
            {"focus_target": {"type": "string"}},
        ),
    },
    {
        "name": "holmes_experiment",
        "description": "Risk-Gate-#1 HTTP harness: baseline/Soft-200 calibration, batch probe, symmetric diff+readback, wire_plan, ingest & vault auth.",
        "inputSchema": _schema(
            [
                "calibrate_baseline",
                "batch_probe",
                "differential_run",
                "wire_plan",
                "ingest_exchange",
                "save_auth",
            ],
            {"attempt_id": {"type": "string"}, "intent_id": {"type": "string"}},
        ),
    },
    {
        "name": "holmes_settle",
        "description": "Lease-fenced atomic CAS settlement with Truth Gate #3 anti-false-narrowed audit & next-frontier handoff.",
        "inputSchema": _schema(
            ["commit_settlement", "settle_and_next"],
            {"attempt_id": {"type": "string"}, "intent_id": {"type": "string"}, "lease_owner": {"type": "string"}},
        ),
    },
    {
        "name": "holmes_finding",
        "description": "Truth Gate #2 finding propose+preflight, de-narrativized BlindBundle, verification receipt, root-cause merge & MD/JSON/SARIF report.",
        "inputSchema": _schema(
            ["propose", "blind_bundle", "record_verification", "curate_merge", "report"],
            {"finding_id": {"type": "string"}, "format": {"type": "string"}},
        ),
    },
]


# ---------------------------------------------------------------------------
# Built-in JIT Tactical Micro-Lenses (<= 300 tokens; overridden by lenses/*.md if present)
# ---------------------------------------------------------------------------

_BUILTIN_LENSES: Dict[str, str] = {
    "lens_web_recon": (
        "[JIT Micro-Lens: web_recon] 1) Extract real routes, verbs & parameter skeletons from entry HTML, "
        "JS bundles/chunks, and API clients—never blind-guess paths. 2) Run calibrate_baseline first to detect "
        "SPA Soft-404 catch-alls and HTTP 200 JSON business_denied envelopes. 3) Batch-probe >=5 routes with "
        "batch_probe and record ProductModel backed by non-auth-wall artifacts."
    ),
    "lens_spa_crypto": (
        "[JIT Micro-Lens: spa_crypto] 1) Use host browser MCP / DevTools to capture WebCrypto/CryptoJS "
        "plaintext, request signing inputs, and SSO session tokens. 2) Bridge captured request/response via "
        "holmes_experiment(ingest_exchange, save_as_auth_profile=...) to persist secrets strictly in 0600 Vault "
        "and wake Parked intents in 0ms."
    ),
    "lens_stateful_diff": (
        "[JIT Micro-Lens: stateful_diff] 1) Establish a verified physical-anchor Owner 2xx BusinessSuccess "
        "baseline first. 2) Use differential_run so ALL non-auth headers (X-CSRF-Token, custom version headers) "
        "and JSON body keys are cloned 100% symmetrically while perturbing ONLY one variable. 3) Pair mutating "
        "writes with readback_arm ('Write-A Read-B') to confirm persistent state change; never claim RuledOut "
        "without symmetric Owner 2xx control."
    ),
    "lens_async_race": (
        "[JIT Micro-Lens: async_race] 1) Mint fresh one-time nonces/tokens in setup steps before concurrent burst. "
        "2) Execute differential_run(kind='concurrent_race') or wire_plan + mandatory post-burst readback "
        "against persistent balance/quota/state to separate true double-spend from idempotent HTTP 200 echo."
    ),
    "lens_whitebox_slice": (
        "[JIT Micro-Lens: whitebox_slice] 1) Audit 3-8 file orthogonal slices from route entry -> auth middleware "
        "-> sink cluster under authorized repo_path. 2) Compare sibling handlers for missing guard checks. "
        "3) Propose static_code_proof with exact file_path, line range, trace_spans (<=8), and preconditions."
    ),
}


def select_jit_micro_lens(state: CaseState, intent: Optional[Intent]) -> Dict[str, str]:
    """Deterministically pick the <= 300 token tactical micro-lens for an Intent."""
    only_repos = bool(state.targets) and all(
        str(t.get("kind", "")).lower() == "repo_path" for t in state.targets.values()
    )
    lens_id = "lens_stateful_diff"
    if only_repos or (intent and intent.surface_profile == SurfaceProfile.WHITEBOX_CODE.value):
        lens_id = "lens_whitebox_slice"
    elif intent and intent.surface_profile in {
        SurfaceProfile.BROWSER_DOM.value,
        SurfaceProfile.SCRIPT_CRYPTO.value,
    }:
        lens_id = "lens_spa_crypto"
    elif intent and intent.kind in {IntentKind.EXPLORE.value, IntentKind.MODULE_MAP.value}:
        lens_id = "lens_web_recon"
    elif intent and (
        "race" in (intent.title + " " + intent.description).lower()
        or (intent.risk_area or "").lower() in {"race", "business_logic"}
        and "concurrent" in intent.description.lower()
    ):
        lens_id = "lens_async_race"

    disk_path = _PLUGIN_ROOT / "lenses" / f"{lens_id.removeprefix('lens_')}.md"
    if disk_path.is_file():
        content = disk_path.read_text(encoding="utf-8").strip()
    else:
        content = _BUILTIN_LENSES[lens_id]
    return {"lens_id": lens_id, "guidance": content}


# ---------------------------------------------------------------------------
# Unified 6-Facade Dispatcher (Shared 1:1 by MCP Server and CLI)
# ---------------------------------------------------------------------------

def _check_version_lock(args: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    exp_root = args.get("expected_install_root") or (args.get("payload") or {}).get("expected_install_root")
    exp_ver = args.get("expected_plugin_version") or (args.get("payload") or {}).get("expected_plugin_version")
    if exp_root and os.path.realpath(str(exp_root)) != os.path.realpath(INSTALL_ROOT):
        return {
            "ok": False,
            "error_code": "VERSION_LOCK_MISMATCH",
            "reason": f"install_root mismatch: expected {os.path.realpath(str(exp_root))!r}, running {INSTALL_ROOT!r}",
            "install_root": INSTALL_ROOT,
            "plugin_version": PLUGIN_VERSION,
        }
    if exp_ver and str(exp_ver) != PLUGIN_VERSION:
        return {
            "ok": False,
            "error_code": "VERSION_LOCK_MISMATCH",
            "reason": f"plugin_version mismatch: expected {exp_ver!r}, running {PLUGIN_VERSION!r}",
            "install_root": INSTALL_ROOT,
            "plugin_version": PLUGIN_VERSION,
        }
    return None


def _check_resume_fence(store: DualLedgerStore, args: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    known = args.get("known_revision")
    if known is None:
        known = (args.get("payload") or {}).get("known_revision")
    if known is None:
        return None
    state = store.load_state()
    if int(known) != state.revision:
        subgoals = project_backward_missing_subgoals(state)
        return {
            "ok": False,
            "error_code": "RESUME_REQUIRED",
            "reason": f"stale known_revision={int(known)} != current revision={state.revision}; re-anchor before mutating",
            "known_revision": int(known),
            "current_revision": state.revision,
            "anchor": build_anchor_view(state),
            "top_frontier": [b.to_dict() for b in rank_frontier(state)[:3]],
            "backward_subgoals_hint": format_backward_subgoals_hint(subgoals, max_items=4),
            "deferred": render_deferred_directions_section(state),
            "install_root": INSTALL_ROOT,
            "plugin_version": PLUGIN_VERSION,
        }
    return None


def _merged_payload(args: Dict[str, Any]) -> Dict[str, Any]:
    out = dict(args.get("payload") or {})
    for k, v in args.items():
        if k not in {"action", "case_dir", "payload", "known_revision"} and k not in out and v is not None:
            out[k] = v
    return out


def dispatch_tool(tool_name: str, args: Dict[str, Any]) -> Dict[str, Any]:
    """Execute one of the 6 Holmes facade tools deterministically."""
    lock_err = _check_version_lock(args)
    if lock_err is not None:
        return lock_err

    action = str(args.get("action") or "").strip().lower()
    case_dir_raw = str(args.get("case_dir") or "").strip()
    ensure(bool(case_dir_raw), "case_dir is required")
    case_dir = Path(case_dir_raw).expanduser().resolve()
    p = _merged_payload(args)

    # ---------------- 1. holmes_case ----------------
    if tool_name == "holmes_case":
        if action == "open":
            case_id = str(p.get("case_id") or case_dir.name)
            objective = str(p.get("objective") or f"Authorized security investigation on {case_id}")
            targets = list(p.get("targets") or [])
            fmt = str(p.get("ledger_format") or "v4")
            store = DualLedgerStore.open_case(
                case_dir=case_dir,
                case_id=case_id,
                objective=objective,
                targets=targets,
                ledger_format=fmt,
                policy=p.get("policy"),
                actor=str(p.get("actor") or ActorRole.OPERATOR.value),
                actor_id=str(p.get("actor_id") or "operator"),
            )
            proj = store.sync_projections()
            return {
                "ok": True,
                "ledger_format": store.ledger_format.value,
                "anchor": store.anchor(),
                "projections": proj,
                "install_root": INSTALL_ROOT,
                "plugin_version": PLUGIN_VERSION,
            }
        if action == "upgrade_v3_to_v4":
            dest_raw = str(p.get("dest_dir") or "").strip()
            ensure(bool(dest_raw), "upgrade_v3_to_v4 requires dest_dir")
            res = upgrade_v3_to_v4(case_dir, Path(dest_raw))
            res["install_root"] = INSTALL_ROOT
            res["plugin_version"] = PLUGIN_VERSION
            return res

        store = DualLedgerStore.attach(case_dir)
        if action == "attach":
            recovered = store.recover_orphaned_attempts()
            proj = store.sync_projections()
            state = store.load_state()
            return {
                "ok": True,
                "ledger_format": store.ledger_format.value,
                "anchor": build_anchor_view(state),
                "recovered_orphans": recovered,
                "top_frontier": [b.to_dict() for b in rank_frontier(state)[:5]],
                "backward_subgoals_hint": format_backward_subgoals_hint(
                    project_backward_missing_subgoals(state)
                ),
                "projections": proj,
                "install_root": INSTALL_ROOT,
                "plugin_version": PLUGIN_VERSION,
            }
        if action == "anchor":
            state = store.load_state()
            return {
                "ok": True,
                "anchor": build_anchor_view(state),
                "top_frontier": [b.to_dict() for b in rank_frontier(state)[:5]],
                "backward_subgoals_hint": format_backward_subgoals_hint(
                    project_backward_missing_subgoals(state)
                ),
                "stall_guard": evaluate_stall_guard(state).to_dict(),
                "deferred": render_deferred_directions_section(state),
                "install_root": INSTALL_ROOT,
                "plugin_version": PLUGIN_VERSION,
            }
        if action == "policy":
            state = store.load_state()
            if p.get("check_url"):
                dec = check_target_egress_gate(
                    state,
                    str(p["check_url"]),
                    method=str(p.get("method") or "GET"),
                    body=p.get("body"),
                    action_kind=str(p.get("action_kind") or "network_read"),
                )
                return {"ok": True, "egress_decision": dec.to_dict(), "revision": state.revision}
            if p.get("check_intel_query"):
                dec = check_clean_room_intel_query(state, str(p["check_intel_query"]))
                return {"ok": True, "intel_decision": dec.to_dict(), "revision": state.revision}
            new_policy = copy.deepcopy(state.policy)
            if isinstance(p.get("policy"), dict):
                new_policy.update(p["policy"])
            if p.get("add_deny_rules"):
                rules = list(new_policy.get("deny_rules") or [])
                rules.extend(p["add_deny_rules"])
                new_policy["deny_rules"] = rules
            if store.ledger_format == LedgerFormat.V4 and store.v4 is not None:
                state = store.v4.append_event(
                    {
                        "type": "policy_updated",
                        "policy": new_policy,
                        "reason": str(p.get("reason") or "Policy updated via holmes_case"),
                    },
                    actor=ActorRole.OPERATOR.value,
                    actor_id=str(p.get("actor_id") or "operator"),
                )
            return {"ok": True, "policy": state.policy, "revision": state.revision}
        if action == "status":
            integrity = store.verify_integrity()
            state = store.load_state()
            return {
                "ok": True,
                "integrity": integrity,
                "anchor": build_anchor_view(state),
                "blackboard": build_blackboard_view(state),
                "completion_audit": run_completion_audit(state),
                "stall_guard": evaluate_stall_guard(state).to_dict(),
                "install_root": INSTALL_ROOT,
                "plugin_version": PLUGIN_VERSION,
            }
        raise KernelError(f"unsupported holmes_case action: {action!r}")

    # All remaining tools operate on an existing Case and enforce `RESUME_REQUIRED`
    store = DualLedgerStore.attach(case_dir)
    fence = _check_resume_fence(store, args)
    if fence is not None:
        return fence

    # ---------------- 2. holmes_plan ----------------
    if tool_name == "holmes_plan":
        if action == "frontier":
            state = store.load_state()
            limit = int(p.get("limit", 10))
            inc = bool(p.get("include_unclaimable", False))
            ranked = rank_frontier(state, include_unclaimable=inc)
            subgoals = project_backward_missing_subgoals(state)
            return {
                "ok": True,
                "revision": state.revision,
                "frontier": [b.to_dict() for b in ranked[:limit]],
                "backward_subgoals": [s.to_dict() for s in subgoals[:8]],
                "backward_subgoals_hint": format_backward_subgoals_hint(subgoals),
                "stall_guard": evaluate_stall_guard(state).to_dict(),
            }
        if action == "upsert_goal":
            goal = Goal.from_dict(p.get("goal") or p)
            state = store.upsert_goal(
                goal,
                actor=str(p.get("actor") or ActorRole.LEAD.value),
                actor_id=str(p.get("actor_id") or "host-main"),
            )
            return {"ok": True, "goal_id": goal.id, "revision": state.revision}
        if action == "upsert_intent":
            raw_it = dict(p.get("intent") or p)
            raw_it.setdefault("id", f"int-{uuid.uuid4().hex[:8]}")
            intent = Intent.from_dict(raw_it)
            state = store.upsert_intent(
                intent,
                actor=str(p.get("actor") or ActorRole.LEAD.value),
                actor_id=str(p.get("actor_id") or "host-main"),
            )
            return {"ok": True, "intent_id": intent.id, "revision": state.revision}
        if action == "claim":
            state = store.load_state()
            worker_id = str(p.get("worker_id") or f"worker-{uuid.uuid4().hex[:6]}")
            lease_ms = int(p.get("lease_ttl_ms") or 120_000)
            target_iid = p.get("intent_id")
            if not target_iid:
                ranked = rank_frontier(state)
                if not ranked:
                    return {
                        "ok": False,
                        "error_code": "NO_CLAIMABLE_INTENTS",
                        "revision": state.revision,
                        "backward_subgoals_hint": format_backward_subgoals_hint(
                            project_backward_missing_subgoals(state)
                        ),
                    }
                target_iid = ranked[0].intent_id
            ensure(target_iid in state.intents, f"unknown intent_id: {target_iid!r}")
            now = unix_millis()
            store.claim_intent(str(target_iid), worker_id, now + lease_ms)
            att_id = f"att-{target_iid}-{uuid.uuid4().hex[:6]}"[:120]
            it_obj = state.intents[str(target_iid)]
            state = store.start_attempt(
                Attempt(
                    id=att_id,
                    intent_id=str(target_iid),
                    worker_id=worker_id,
                    hypothesis_id=it_obj.hypothesis_id,
                    started_at_ms=now,
                ),
                actor=ActorRole.WORKER.value,
                actor_id=worker_id,
            )
            claimed_intent = state.intents[str(target_iid)]
            return {
                "ok": True,
                "intent": claimed_intent.to_dict(),
                "attempt_id": att_id,
                "worker_id": worker_id,
                "lease_expires_at_ms": now + lease_ms,
                "scoped_context_lens": build_scoped_context_lens(state, claimed_intent.target or "*"),
                "jit_micro_lens": select_jit_micro_lens(state, claimed_intent),
                "backward_subgoals_hint": format_backward_subgoals_hint(
                    project_backward_missing_subgoals(state)
                ),
                "revision": state.revision,
            }
        if action == "defer":
            raw_dd = dict(p.get("deferral") or p)
            raw_dd.setdefault("id", f"def-{uuid.uuid4().hex[:8]}")
            now = unix_millis()
            raw_dd.setdefault("created_at_ms", now)
            raw_dd.setdefault("updated_at_ms", now)
            dd = DeferredDirection.from_dict(raw_dd)
            state = store.defer_direction(
                dd,
                actor=str(p.get("actor") or ActorRole.LEAD.value),
                actor_id=str(p.get("actor_id") or "host-main"),
            )
            return {"ok": True, "deferral_id": dd.id, "revision": state.revision}
        raise KernelError(f"unsupported holmes_plan action: {action!r}")

    # ---------------- 3. holmes_cognition ----------------
    if tool_name == "holmes_cognition":
        if action == "upsert_model":
            pm = ProductModel.from_dict(p.get("model") or p)
            state = store.upsert_product_model(
                pm,
                actor=str(p.get("actor") or ActorRole.LEAD.value),
                actor_id=str(p.get("actor_id") or "host-main"),
            )
            return {
                "ok": True,
                "model_id": pm.id,
                "version": pm.version,
                "stale_references": [s.to_dict() for s in state.compute_stale_references()],
                "revision": state.revision,
            }
        if action == "upsert_invariant":
            inv = Invariant.from_dict(p.get("invariant") or p)
            state = store.upsert_invariant(
                inv,
                actor=str(p.get("actor") or ActorRole.LEAD.value),
                actor_id=str(p.get("actor_id") or "host-main"),
            )
            return {
                "ok": True,
                "invariant_id": inv.id,
                "version": inv.version,
                "stale_references": [s.to_dict() for s in state.compute_stale_references()],
                "revision": state.revision,
            }
        if action == "upsert_hypothesis":
            hyp = Hypothesis.from_dict(p.get("hypothesis") or p)
            state = store.upsert_hypothesis(
                hyp,
                actor=str(p.get("actor") or ActorRole.LEAD.value),
                actor_id=str(p.get("actor_id") or "host-main"),
            )
            return {
                "ok": True,
                "hypothesis_id": hyp.id,
                "status": state.hypotheses[hyp.id].status if hyp.id in state.hypotheses else hyp.status,
                "revision": state.revision,
            }
        if action == "upsert_workflow_graph":
            wg = WorkflowStateGraph.from_dict(p.get("graph") or p)
            if store.ledger_format == LedgerFormat.V4 and store.v4 is not None:
                state = store.v4.append_event(
                    {"type": "workflow_state_graph_upserted", "graph": wg.to_dict()},
                    actor=ActorRole.LEAD.value,
                    actor_id=str(p.get("actor_id") or "host-main"),
                )
            else:
                assert store.v3 is not None
                store.v3.add_lead(f"[WORKFLOW:{wg.workflow_id}] {wg.entity_family}", source="host-main")
                state = store.load_state()
            return {"ok": True, "workflow_id": wg.workflow_id, "revision": state.revision}
        if action == "bind_capability":
            out: Dict[str, Any] = {"ok": True}
            if p.get("primitive"):
                prim = Primitive.from_dict(p["primitive"])
                store.record_primitive(prim)
                out["primitive_id"] = prim.id
            if p.get("contract"):
                pid = str(p.get("primitive_id") or out.get("primitive_id") or "")
                ensure(bool(pid), "bind_capability contract requires primitive_id")
                cc = CapabilityContract.from_dict(p["contract"])
                store.bind_capability_contract(pid, cc)
                out["contract_bound_to"] = pid
            if p.get("prerequisites"):
                pset = PrerequisiteSet.from_dict(p["prerequisites"])
                store.bind_prerequisite_set(
                    str(p.get("subject_kind") or "intent"),
                    str(p["subject_id"]),
                    pset,
                )
                out["prerequisite_bound_to"] = p["subject_id"]
            if p.get("trust_edge"):
                eid = str(p.get("edge_id") or f"te-{uuid.uuid4().hex[:6]}")
                edge = CrossOriginTrustEdge.from_dict(p["trust_edge"])
                store.upsert_trust_edge(eid, edge)
                out["trust_edge_id"] = eid
            out["revision"] = store.load_state().revision
            return out
        if action == "query_lens":
            state = store.load_state()
            focus = str(p.get("focus_target") or "*")
            return {
                "ok": True,
                "lens": build_scoped_context_lens(state, focus),
                "revision": state.revision,
            }
        if action == "palace_search":
            state = store.load_state()
            palace_dir = Path(str(p.get("palace_dir") or state.mind_palace_dir or (case_dir / "mind_palace")))
            mp = MindPalaceStore(palace_dir)
            seed_file = _PLUGIN_ROOT / "lenses" / "seed_palace_cards.jsonl"
            if not p.get("publish_card") and mp.entry_count() == 0 and seed_file.is_file():
                mp.seed_from_jsonl(seed_file)
            if p.get("publish_card"):
                card = EpisodicCard.from_dict(p["publish_card"])
                entry = mp.publish_card(
                    card,
                    forbidden_hosts=collect_case_forbidden_terms(state),
                    allowed_case_ids=p.get("allowed_case_ids") or (),
                )
                return {"ok": True, "published_entry_id": entry["id"], "revision": state.revision}
            res = mp.search(
                text=p.get("text"),
                tag=p.get("tag"),
                finding_class=p.get("class"),
                current_case_id=state.case_id,
                limit=int(p.get("limit", 5)),
            )
            if p.get("import_first_hit") and res["hits"]:
                h0 = res["hits"][0]
                card = EpisodicCard(
                    id=h0["id"],
                    title=h0["title"],
                    finding_class=h0["class"],
                    mechanism=h0["mechanism"],
                    invariant_pattern=h0["invariant_pattern"],
                    signals=h0.get("signals") or [],
                    verification_hint=h0.get("verification_hint") or "Verify against live target",
                    tags=h0.get("tags") or [],
                    source_case_id=h0.get("source_case_id") or "palace",
                    published_at_ms=unix_millis(),
                )
                import_card_to_case(store, card)
            res["ok"] = True
            res["revision"] = store.load_state().revision
            return res
        raise KernelError(f"unsupported holmes_cognition action: {action!r}")

    # ---------------- 4. holmes_experiment ----------------
    if tool_name == "holmes_experiment":
        att_id = p.get("attempt_id")
        int_id = p.get("intent_id")
        if action == "calibrate_baseline":
            return calibrate_baseline(
                store,
                str(p["origin"]),
                auth_profile=p.get("auth_profile"),
                denied_probe_path=p.get("denied_probe_path"),
                owner_probe_path=p.get("owner_probe_path"),
                code_pointer=p.get("code_pointer"),
                attempt_id=att_id,
                intent_id=int_id,
            )
        if action == "batch_probe":
            return batch_probe(
                store,
                list(p.get("probes") or []),
                max_workers=int(p.get("max_workers", 8)),
                attempt_id=att_id,
                intent_id=int_id,
            )
        if action == "differential_run":
            return differential_run(
                store,
                dict(p["baseline_arm"]),
                dict(p["perturbation"]),
                readback_arm=p.get("readback_arm"),
                hypothesis_id=p.get("hypothesis_id"),
                competing_hypothesis_ids=p.get("competing_hypothesis_ids") or (),
                attempt_id=att_id,
                intent_id=int_id,
            )
        if action == "wire_plan":
            return execute_http_sequence(
                store,
                list(p.get("steps") or []),
                max_steps=int(p.get("max_steps", 12)),
                attempt_id=att_id,
                intent_id=int_id,
                clean_cookie_jar=bool(p.get("clean_cookie_jar", True)),
            )
        if action == "ingest_exchange":
            return ingest_exchange(
                store,
                dict(p["request"]),
                dict(p["response"]),
                attempt_id=att_id,
                intent_id=int_id,
                on_wire=bool(p.get("on_wire", True)),
                role=str(p.get("role") or "browser"),
                save_as_auth_profile=p.get("save_as_auth_profile"),
            )
        if action == "save_auth":
            return save_auth_profile(
                store,
                str(p["profile_id"]),
                str(p["origin"]),
                headers=p.get("headers"),
                cookies=p.get("cookies"),
                role=p.get("role"),
            )
        raise KernelError(f"unsupported holmes_experiment action: {action!r}")

    # ---------------- 5. holmes_settle ----------------
    if tool_name == "holmes_settle":
        if action in {"commit_settlement", "settle_and_next"}:
            res = store.commit_settlement_cas(
                attempt_id=str(p["attempt_id"]),
                intent_id=str(p["intent_id"]),
                lease_owner=str(p["lease_owner"]),
                verdict=p.get("verdict"),
                attempt_outcome=str(p.get("attempt_outcome") or AttemptOutcome.COMPLETED.value),
                outcome_summary=p.get("outcome_summary"),
                risk_coverage=[RiskCoverageEntry.from_dict(x) for x in (p.get("risk_coverage") or [])],
                dead_ends=[DeadEnd.from_dict(x) for x in (p.get("dead_ends") or [])],
                gaps=[Gap.from_dict(x) for x in (p.get("gaps") or [])],
                deferred_directions=[
                    DeferredDirection.from_dict(x) for x in (p.get("deferred_directions") or [])
                ],
                blocked_edges=list(p.get("blocked_edges") or []),
                anomaly_leads=[AnomalyLead.from_dict(x) for x in (p.get("anomaly_leads") or [])],
                recon_notes=[CognitionNote.from_dict(x) for x in (p.get("recon_notes") or [])],
                evidence_links=[EvidenceLink.from_dict(x) for x in (p.get("evidence_links") or [])],
                tool_call_count=int(p.get("tool_call_count", 0)),
                usage=p.get("usage"),
                capsule_hash=p.get("capsule_hash"),
                expected_revision=p.get("expected_revision"),
            )
            store.sync_projections()
            out: Dict[str, Any] = {
                "ok": True,
                "intent_id": str(p["intent_id"]),
                "final_verdict": res.final_verdict,
                "truth_gate_3_approved": (res.audit.approved if res.audit is not None else True),
                "truth_gate_3_reason": (res.audit.reason if res.audit is not None else "ok"),
                "spawned_child_intent_ids": res.spawned_child_intent_ids,
                "revision": res.state.revision,
            }
            if action == "settle_and_next":
                ranked = rank_frontier(res.state)
                subgoals = project_backward_missing_subgoals(res.state)
                next_intent = res.state.intents.get(ranked[0].intent_id) if ranked else None
                out["next_frontier"] = [b.to_dict() for b in ranked[:5]]
                out["backward_subgoals_hint"] = format_backward_subgoals_hint(subgoals)
                out["stall_guard"] = evaluate_stall_guard(res.state).to_dict()
                if next_intent is not None:
                    out["next_jit_micro_lens"] = select_jit_micro_lens(res.state, next_intent)
            return out
        raise KernelError(f"unsupported holmes_settle action: {action!r}")

    # ---------------- 6. holmes_finding ----------------
    if tool_name == "holmes_finding":
        if action == "propose":
            raw_f = dict(p.get("finding") or p)
            raw_f.setdefault("id", f"finding-{uuid.uuid4().hex[:8]}")
            finding = Finding.from_dict(raw_f)
            return propose_finding_with_preflight(
                store,
                finding,
                run_hot_preflight=bool(p.get("run_hot_preflight", True)),
                actor_id=str(p.get("actor_id") or "host-worker"),
            )
        if action == "blind_bundle":
            fid = str(p["finding_id"])
            bundle = build_blind_bundle(store, fid, run_tier1=bool(p.get("run_tier1", True)))
            return {"ok": True, "blind_bundle": bundle}
        if action == "record_verification":
            return record_finding_verification(
                store,
                str(p["finding_id"]),
                outcome=str(p["outcome"]),
                summary=str(p.get("summary") or ""),
                verifier_id=str(p.get("verifier_id") or "blind-judge"),
                verifier_model=p.get("verifier_model"),
                max_severity=p.get("max_severity"),
                repair_hint=p.get("repair_hint"),
            )
        if action == "curate_merge":
            return curate_and_merge_findings(store, actor_id=str(p.get("actor_id") or "curator"))
        if action == "report":
            fmt = str(p.get("format") or "md")
            rendered = export_report(
                store,
                fmt=fmt,
                include_candidates=bool(p.get("include_candidates", False)),
                redact=bool(p.get("redact", True)),
            )
            return {"ok": True, "format": fmt, "content": rendered}
        raise KernelError(f"unsupported holmes_finding action: {action!r}")

    raise KernelError(f"unknown holmes tool: {tool_name!r}")


# ---------------------------------------------------------------------------
# Stdio JSON-RPC 2.0 MCP Server (Supports Content-Length & NDJSON Framing)
# ---------------------------------------------------------------------------

def _read_message(stream: Any) -> Tuple[Optional[Dict[str, Any]], str]:
    """Read one JSON-RPC message from binary stdin; returns `(msg_or_None, framing_mode)`."""
    while True:
        first_line = stream.readline()
        if not first_line:
            return None, "ndjson"
        stripped = first_line.strip()
        if not stripped:
            continue
        if stripped.startswith(b"{"):
            return json.loads(stripped.decode("utf-8")), "ndjson"
        # Header-based `Content-Length` framing
        headers: Dict[str, str] = {}
        line = first_line
        while line and line.strip():
            decoded = line.decode("ascii", errors="replace").strip()
            if ":" in decoded:
                k, v = decoded.split(":", 1)
                headers[k.strip().lower()] = v.strip()
            line = stream.readline()
        length = int(headers.get("content-length", "0"))
        if length <= 0:
            return None, "lsp"
        body = stream.read(length)
        return json.loads(body.decode("utf-8")), "lsp"


def _write_message(stream: Any, payload: Dict[str, Any], framing: str) -> None:
    raw = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    if framing == "lsp":
        header = f"Content-Length: {len(raw)}\r\n\r\n".encode("ascii")
        stream.write(header + raw)
    else:
        stream.write(raw + b"\n")
    stream.flush()


def handle_jsonrpc_request(msg: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    req_id = msg.get("id")
    method = str(msg.get("method") or "")
    params = msg.get("params") or {}

    if method == "notifications/initialized":
        return None
    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": MCP_PROTOCOL_VERSION,
                "capabilities": {"tools": {}},
                "serverInfo": {
                    "name": "holmes-plugin",
                    "version": PLUGIN_VERSION,
                    "install_root": INSTALL_ROOT,
                },
            },
        }
    if method == "ping":
        return {"jsonrpc": "2.0", "id": req_id, "result": {}}
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOLS_SCHEMA}}
    if method == "tools/call":
        tname = str(params.get("name") or "")
        targs = dict(params.get("arguments") or {})
        try:
            res = dispatch_tool(tname, targs)
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{"type": "text", "text": json.dumps(res, ensure_ascii=False)}],
                    "isError": not bool(res.get("ok", True)),
                },
            }
        except Exception as exc:
            err_body = {"ok": False, "error": str(exc), "error_type": type(exc).__name__}
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{"type": "text", "text": json.dumps(err_body, ensure_ascii=False)}],
                    "isError": True,
                },
            }
    if req_id is None:
        return None
    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {"code": -32601, "message": f"Method not found: {method}"},
    }


def serve_stdio() -> None:
    stdin = sys.stdin.buffer
    stdout = sys.stdout.buffer
    while True:
        try:
            msg, framing = _read_message(stdin)
        except Exception as exc:
            _write_message(
                stdout,
                {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": str(exc)}},
                "ndjson",
            )
            continue
        if msg is None:
            break
        reply = handle_jsonrpc_request(msg)
        if reply is not None:
            _write_message(stdout, reply, framing)


if __name__ == "__main__":
    serve_stdio()
