"""Tests for Holmes P2 cognitive planner: 6-Band ordering, role guards, typed prerequisites,
cross-origin trust edges, bounded k<=2 backward subgoal projection/discounting,
IDS/VoI anti-bias scoring, closed-hypothesis auto-pruning, and evidence-aware StallGuard.
"""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from core.ledger.router import DualLedgerStore
from core.models import (
    ActorRole,
    Attempt,
    AttemptOutcome,
    CapabilityContract,
    CapabilityFamily,
    CapabilityPredicate,
    CapabilityYieldSpec,
    CrossOriginTrustEdge,
    EndpointSignal,
    ExecutionRecord,
    Gap,
    Goal,
    Hypothesis,
    HypothesisStatus,
    Intent,
    IntentKind,
    IntentStatus,
    KernelError,
    PrerequisiteSet,
    Primitive,
    RiskCoverageEntry,
    RiskCoverageOutcome,
    System1IntentOrigin,
    TacticalPhase,
    TargetScope,
    unix_millis,
)
from core.planner import (
    BACKWARD_DISCOUNT_MAX_DELTA,
    compute_backward_subgoal_discount_delta,
    evaluate_stall_guard,
    format_backward_subgoals_hint,
    guard_intent_upsert,
    ids_frontier_score,
    intent_priority_band,
    is_intent_claimable_open,
    is_prerequisite_satisfied,
    project_backward_missing_subgoals,
    rank_frontier,
)


def _open_temp_v4_store(tmp: str, extra_targets=None) -> DualLedgerStore:
    targets = [
        {"kind": "web_origin", "origin": "https://app.acme.test"},
        {"kind": "web_origin", "origin": "https://idp.acme.test"},
    ]
    if extra_targets:
        targets.extend(extra_targets)
    return DualLedgerStore.open_case(
        case_dir=Path(tmp) / "case-v4",
        case_id="case-p2-planner",
        objective="Verify P2 cognitive planner invariants",
        targets=targets,
        ledger_format="v4",
    )


class TestPlannerVoIBackward(unittest.TestCase):
    def test_six_band_ordering_and_worker_role_guard(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = _open_temp_v4_store(tmp)
            art = store.store_artifact(b"verified bypass proof", label="bypass-proof")
            # Verified non-auth bypass primitive for Band 1 chain
            store.record_primitive(
                Primitive(
                    id="prim-bypass-1",
                    kind="path_normalization_bypass",
                    target="https://app.acme.test",
                    summary="Verified reverse-proxy path norm bypass",
                    artifact_hashes=[art.hash],
                    verified=True,
                )
            )
            store.bind_capability_contract(
                "prim-bypass-1",
                CapabilityContract(
                    family=CapabilityFamily("path_normalization_bypass"),
                    target_scope=TargetScope.exact_origin("https://app.acme.test"),
                    verified=True,
                    credential_epoch=0,
                ),
            )

            intents = [
                Intent(
                    id="int-completion-sweep-1",
                    title="Band 5 completion sweep",
                    description="Sweep uncovered low-priority cells",
                    kind=IntentKind.EXPLORE.value,
                    target="https://app.acme.test",
                    priority=40,
                    system1_origin=System1IntentOrigin.COMPLETION_SWEEP.value,
                    fast_settlement_only=True,
                ),
                Intent(
                    id="int-hygiene-1",
                    title="Band 4 hygiene explore",
                    description="Perimeter header hygiene check",
                    kind=IntentKind.MODULE_MAP.value,
                    target="https://app.acme.test",
                    priority=190,
                    tactical_phase=TacticalPhase.PHASE3_PERIMETER_HYGIENE.value,
                ),
                Intent(
                    id="int-core-strike-1",
                    title="Band 3 core deep strike",
                    description="Test IDOR on /api/v1/orders",
                    kind=IntentKind.DEEP_STRIKE.value,
                    target="https://app.acme.test/api/v1/orders",
                    priority=150,
                    risk_area="idor_bac",
                ),
                Intent(
                    id="int-seed-origin-1",
                    title="Band 2 seed recon",
                    description="Initial origin baseline recon",
                    kind=IntentKind.EXPLORE.value,
                    target="https://app.acme.test",
                    priority=100,
                    system1_origin=System1IntentOrigin.TIER0_SEED_RECON.value,
                ),
                Intent(
                    id="int-chain-1",
                    title="Band 1 verified non-auth chain",
                    description="Chain path norm bypass into admin endpoint",
                    kind=IntentKind.CHAIN.value,
                    target="https://app.acme.test/admin",
                    priority=130,
                    source_primitive_ids=["prim-bypass-1"],
                ),
                Intent(
                    id="int-p0-directive",
                    title="Band 0 P0 operator directive",
                    description="Immediate operator focus check",
                    kind=IntentKind.DEEP_DIVE.value,
                    target="https://app.acme.test/billing",
                    priority=260,
                    created_by_role=ActorRole.OPERATOR.value,
                ),
            ]
            for it in intents:
                store.upsert_intent(it, actor=ActorRole.OPERATOR.value, actor_id="op-1")

            ranked = store.rank_frontier()
            ordered_ids = [b.intent_id for b in ranked]
            ordered_bands = [b.band for b in ranked]
            self.assertEqual(ordered_bands, [0, 1, 2, 3, 4, 5])
            self.assertEqual(
                ordered_ids,
                [
                    "int-p0-directive",
                    "int-chain-1",
                    "int-seed-origin-1",
                    "int-core-strike-1",
                    "int-hygiene-1",
                    "int-completion-sweep-1",
                ],
            )

            # Worker role guardrails: clamps priority <= 140, forbids reserved prefixes & system1_origin
            worker_it = Intent(
                id="int-worker-custom",
                title="Worker proposed strike",
                description="Worker trying to set P0 priority",
                kind=IntentKind.DEEP_STRIKE.value,
                target="https://app.acme.test",
                priority=300,
            )
            guarded = guard_intent_upsert(worker_it, ActorRole.WORKER.value)
            self.assertEqual(guarded.priority, 140)
            self.assertEqual(intent_priority_band(store.load_state(), guarded), 3)

            with self.assertRaises(KernelError):
                guard_intent_upsert(
                    Intent(
                        id="int-autochain-hijack",
                        title="Forged kernel prefix",
                        description="Worker trying to forge Band 1 prefix",
                        priority=120,
                    ),
                    ActorRole.WORKER.value,
                )
            with self.assertRaises(KernelError):
                guard_intent_upsert(
                    Intent(
                        id="int-worker-s1",
                        title="Forged system1_origin",
                        description="Worker trying to forge system1_origin",
                        system1_origin=System1IntentOrigin.VERIFIED_BYPASS_CHAIN.value,
                    ),
                    ActorRole.WORKER.value,
                )

    def test_typed_prerequisites_disjoint_families_and_cross_origin_trust_edge(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = _open_temp_v4_store(tmp)
            art = store.store_artifact(b"evidence", label="ev")

            # 1. Record a verified `cipher_info_leak` primitive -> MUST NOT satisfy `request_signer`!
            store.record_primitive(
                Primitive(
                    id="prim-cipher-leak",
                    kind="cipher_info_leak",
                    target="https://app.acme.test",
                    summary="Leaked AES key material in JS bundle",
                    artifact_hashes=[art.hash],
                    verified=True,
                )
            )
            store.bind_capability_contract(
                "prim-cipher-leak",
                CapabilityContract(
                    family=CapabilityFamily("cipher_info_leak"),
                    target_scope=TargetScope.exact_origin("https://app.acme.test"),
                    verified=True,
                ),
            )

            # 2. Record a verified `guest` auth_session on IdP -> MUST NOT satisfy `tenant_a_owner`!
            store.record_primitive(
                Primitive(
                    id="prim-guest-idp",
                    kind="auth_session",
                    target="https://idp.acme.test",
                    summary="Guest session on IdP",
                    artifact_hashes=[art.hash],
                    verified=True,
                )
            )
            store.bind_capability_contract(
                "prim-guest-idp",
                CapabilityContract(
                    family=CapabilityFamily("auth_session"),
                    target_scope=TargetScope.exact_origin("https://idp.acme.test"),
                    attributes={"role": "guest"},
                    verified=True,
                ),
            )

            # 3. Consumer intent requiring `request_signer` + producer declaring `expected_yields`
            #    Verify `expected_yields` is NEVER treated as satisfied!
            store.upsert_intent(
                Intent(
                    id="int-yield-signer",
                    title="Synthesize request signer",
                    description="Attempt to build request signer",
                    kind=IntentKind.PROBE_SYNTHESIS.value,
                    target="https://app.acme.test",
                    expected_yields=[
                        CapabilityYieldSpec(
                            family=CapabilityFamily("request_signer"),
                            target_scope=TargetScope.exact_origin("https://app.acme.test"),
                        )
                    ],
                )
            )
            signer_prereq = PrerequisiteSet(
                all_of=[
                    CapabilityPredicate(
                        family=CapabilityFamily("request_signer"),
                        target_scope=TargetScope.exact_origin("https://app.acme.test"),
                    )
                ]
            )
            state = store.load_state()
            ok_signer, missing_signer = is_prerequisite_satisfied(
                state, signer_prereq, consumer_target="https://app.acme.test"
            )
            self.assertFalse(ok_signer)
            self.assertEqual(len(missing_signer), 1)
            self.assertEqual(missing_signer[0].family.family, "request_signer")

            # Check guest role rejected for tenant_a_owner requirement
            owner_pred = PrerequisiteSet(
                all_of=[
                    CapabilityPredicate(
                        family=CapabilityFamily("auth_session"),
                        target_scope=TargetScope.exact_origin("https://idp.acme.test"),
                        required_attributes={"role": "tenant_a_owner"},
                    )
                ]
            )
            ok_owner, _ = is_prerequisite_satisfied(state, owner_pred)
            self.assertFalse(ok_owner)

            # 4. Unauthorized CrossOriginTrustEdge MUST be rejected!
            with self.assertRaises(KernelError):
                store.upsert_trust_edge(
                    "te-illegal",
                    CrossOriginTrustEdge(
                        trust_kind="idp_to_relying_party",
                        idp_origin="https://idp.acme.test",
                        relying_origins=["https://evil.external.test"],
                    ),
                )

            # 5. Authorized single-hop IdP -> RelyingParty trust edge unlocks Parked intent!
            store.upsert_intent(
                Intent(
                    id="int-app-authed-strike",
                    title="Authenticated strike on app",
                    description="Needs SSO session from IdP on app origin",
                    kind=IntentKind.DEEP_STRIKE.value,
                    target="https://app.acme.test/api/profile",
                    status=IntentStatus.PARKED.value,
                    prerequisites=PrerequisiteSet(
                        all_of=[
                            CapabilityPredicate(
                                family=CapabilityFamily("auth_session"),
                                target_scope=TargetScope.exact_origin("https://app.acme.test"),
                                required_attributes={"role": "tenant_a_owner"},
                            )
                        ]
                    ),
                )
            )
            store.upsert_trust_edge(
                "te-sso-1",
                CrossOriginTrustEdge(
                    trust_kind="idp_to_relying_party",
                    idp_origin="https://idp.acme.test",
                    relying_origins=["https://app.acme.test"],
                ),
            )
            # Now bind verified `tenant_a_owner` session on IdP -> auto-wakes Parked intent on app!
            store.record_primitive(
                Primitive(
                    id="prim-owner-idp",
                    kind="auth_session",
                    target="https://idp.acme.test",
                    summary="Verified tenant_a_owner SSO session on IdP",
                    artifact_hashes=[art.hash],
                    verified=True,
                )
            )
            state_after = store.bind_capability_contract(
                "prim-owner-idp",
                CapabilityContract(
                    family=CapabilityFamily("auth_session"),
                    target_scope=TargetScope.exact_origin("https://idp.acme.test"),
                    attributes={"role": "tenant_a_owner"},
                    verified=True,
                ),
            )
            woken = state_after.intents["int-app-authed-strike"]
            self.assertEqual(woken.status, IntentStatus.OPEN.value)
            claimable, reason = is_intent_claimable_open(state_after, woken)
            self.assertTrue(claimable, f"expected woken intent to be claimable, got: {reason}")

    def test_backward_subgoals_two_hop_discount_dedup_and_clamp(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = _open_temp_v4_store(tmp)

            # High-value blocked sink requiring `request_signer`
            store.upsert_intent(
                Intent(
                    id="int-sink-transfer",
                    title="Signed wire transfer IDOR",
                    description="Needs verified HMAC request_signer",
                    kind=IntentKind.DEEP_STRIKE.value,
                    target="https://app.acme.test/api/transfer",
                    priority=180,
                    status=IntentStatus.PARKED.value,
                    prerequisites=PrerequisiteSet(
                        all_of=[
                            CapabilityPredicate(
                                family=CapabilityFamily("request_signer"),
                                target_scope=TargetScope.exact_origin("https://app.acme.test"),
                            )
                        ]
                    ),
                )
            )
            # Hop-1 producer yielding `request_signer`, itself blocked on `cipher_info_leak`
            store.upsert_intent(
                Intent(
                    id="int-prod-signer",
                    title="Reconstruct HMAC request signer",
                    description="Needs leaked secret key first",
                    kind=IntentKind.PROBE_SYNTHESIS.value,
                    target="https://app.acme.test",
                    priority=110,
                    prerequisites=PrerequisiteSet(
                        all_of=[
                            CapabilityPredicate(
                                family=CapabilityFamily("cipher_info_leak"),
                                target_scope=TargetScope.exact_origin("https://app.acme.test"),
                            )
                        ]
                    ),
                    expected_yields=[
                        CapabilityYieldSpec(
                            family=CapabilityFamily("request_signer"),
                            target_scope=TargetScope.exact_origin("https://app.acme.test"),
                        )
                    ],
                )
            )
            # Hop-2 producer yielding `cipher_info_leak` (claimable right now!)
            store.upsert_intent(
                Intent(
                    id="int-prod-cipher",
                    title="Extract signing secret from webpack bundle",
                    description="Reverse engineer bundle for HMAC secret",
                    kind=IntentKind.DEEP_DIVE.value,
                    target="https://app.acme.test",
                    priority=110,
                    expected_yields=[
                        CapabilityYieldSpec(
                            family=CapabilityFamily("cipher_info_leak"),
                            target_scope=TargetScope.exact_origin("https://app.acme.test"),
                        )
                    ],
                )
            )
            # Unrelated sibling intent at same base priority 110
            store.upsert_intent(
                Intent(
                    id="int-unrelated",
                    title="Unrelated endpoint check",
                    description="Check marketing FAQ endpoint",
                    kind=IntentKind.DEEP_DIVE.value,
                    target="https://app.acme.test",
                    priority=110,
                )
            )

            state = store.load_state()
            subgoals = project_backward_missing_subgoals(state)
            hops_by_fam = {(s.sink_id, s.predicate.family.family): s.hop_distance for s in subgoals}
            self.assertEqual(hops_by_fam.get(("int-sink-transfer", "request_signer")), 1)
            self.assertEqual(hops_by_fam.get(("int-sink-transfer", "cipher_info_leak")), 2)

            hint_text = format_backward_subgoals_hint(subgoals)
            self.assertIn("[BACKWARD SEARCH MISSING SUBGOALS]", hint_text)
            self.assertIn("request_signer", hint_text)
            self.assertIn("cipher_info_leak", hint_text)

            d1 = compute_backward_subgoal_discount_delta(
                state, state.intents["int-prod-signer"], subgoals=subgoals
            )
            d2 = compute_backward_subgoal_discount_delta(
                state, state.intents["int-prod-cipher"], subgoals=subgoals
            )
            self.assertGreater(d1, 0)
            self.assertGreater(d2, 0)
            # Hop-1 (`gamma=0.75`) for int-sink-transfer > Hop-2 (`gamma^2=0.5625`) contribution from same sink
            # Note: int-prod-cipher also unlocks int-prod-signer at hop=1, so test single-sink deduplication explicitly!
            single_sink_subs = [s for s in subgoals if s.sink_id == "int-sink-transfer"]
            d1_single = compute_backward_subgoal_discount_delta(
                state, state.intents["int-prod-signer"], subgoals=single_sink_subs
            )
            d2_single = compute_backward_subgoal_discount_delta(
                state, state.intents["int-prod-cipher"], subgoals=single_sink_subs
            )
            self.assertGreater(d1_single, d2_single)
            self.assertGreater(d2_single, 0)

            # Claimable frontier ranks `int-prod-cipher` strictly ABOVE `int-unrelated`!
            ranked = rank_frontier(state)
            ranked_ids = [b.intent_id for b in ranked]
            self.assertLess(ranked_ids.index("int-prod-cipher"), ranked_ids.index("int-unrelated"))

            # Verify sink_id deduplication and hard <= 30 clamp across many sinks
            for i in range(10):
                store.upsert_intent(
                    Intent(
                        id=f"int-many-sink-{i}",
                        title=f"High value sink {i}",
                        description="Needs cipher leak",
                        kind=IntentKind.DEEP_STRIKE.value,
                        target="https://app.acme.test",
                        priority=200,
                        status=IntentStatus.PARKED.value,
                        prerequisites=PrerequisiteSet(
                            all_of=[
                                CapabilityPredicate(
                                    family=CapabilityFamily("cipher_info_leak"),
                                    target_scope=TargetScope.exact_origin("https://app.acme.test"),
                                ),
                                # Second path to SAME sink
                                CapabilityPredicate(
                                    family=CapabilityFamily("request_signer"),
                                    target_scope=TargetScope.exact_origin("https://app.acme.test"),
                                ),
                            ]
                        ),
                    )
                )
            st_many = store.load_state()
            clamped = compute_backward_subgoal_discount_delta(
                st_many, st_many.intents["int-prod-cipher"]
            )
            self.assertEqual(clamped, BACKWARD_DISCOUNT_MAX_DELTA)

    def test_ids_voi_never_penalizes_401_403_and_boosts_cracked_outer_gate(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = _open_temp_v4_store(
                tmp, extra_targets=[{"kind": "web_origin", "origin": "https://dead.acme.test"}]
            )
            a_auth = store.store_artifact(b"403 forbidden", label="403")
            a_404 = store.store_artifact(b"404 not found", label="404")

            # Record 403 AuthWall on app.acme.test and 404 NotFound on dead.acme.test
            store.record_execution(
                ExecutionRecord(
                    id="exec-403",
                    actor=ActorRole.WORKER.value,
                    actor_id="w1",
                    tool="http_request",
                    target="https://app.acme.test/api/vault",
                    args_preview="GET /api/vault",
                    artifact_hashes=[a_auth.hash],
                    endpoint={
                        "origin": "https://app.acme.test",
                        "path_template": "/api/vault",
                        "method": "GET",
                        "role": "anon",
                        "status": 403,
                        "signal": EndpointSignal.AUTH_WALL.value,
                        "on_wire": True,
                        "artifact_hash": a_auth.hash,
                    },
                )
            )
            store.record_execution(
                ExecutionRecord(
                    id="exec-404",
                    actor=ActorRole.WORKER.value,
                    actor_id="w1",
                    tool="http_request",
                    target="https://dead.acme.test/api/missing",
                    args_preview="GET /api/missing",
                    artifact_hashes=[a_404.hash],
                    endpoint={
                        "origin": "https://dead.acme.test",
                        "path_template": "/api/missing",
                        "method": "GET",
                        "role": "anon",
                        "status": 404,
                        "signal": EndpointSignal.NOT_FOUND.value,
                        "on_wire": True,
                        "artifact_hash": a_404.hash,
                    },
                )
            )

            it_auth = Intent(
                id="int-authwall",
                title="Probe AuthWall endpoint",
                description="Protected endpoint returned 403",
                kind=IntentKind.DEEP_STRIKE.value,
                target="https://app.acme.test/api/vault",
                priority=120,
            )
            it_404 = Intent(
                id="int-dead404",
                title="Probe dead 404 endpoint",
                description="Endpoint returned 404",
                kind=IntentKind.DEEP_STRIKE.value,
                target="https://dead.acme.test/api/missing",
                priority=120,
            )
            store.upsert_intent(it_auth)
            store.upsert_intent(it_404)

            st = store.load_state()
            bd_auth = ids_frontier_score(st, st.intents["int-authwall"])
            bd_404 = ids_frontier_score(st, st.intents["int-dead404"])
            self.assertGreaterEqual(bd_auth.realizability, 1.0)
            self.assertLess(bd_404.realizability, 1.0)
            self.assertGreater(bd_auth.total_score, bd_404.total_score)

            # Now crack an outer gate on https://app.acme.test -> sibling gets 2.5x boost!
            store.record_primitive(
                Primitive(
                    id="prim-filter-bypass",
                    kind="client_identity_or_filter_bypass",
                    target="https://app.acme.test",
                    summary="X-Forwarded-For bypasses perimeter ACL",
                    artifact_hashes=[a_auth.hash],
                    verified=True,
                )
            )
            st_cracked = store.bind_capability_contract(
                "prim-filter-bypass",
                CapabilityContract(
                    family=CapabilityFamily("client_identity_or_filter_bypass"),
                    target_scope=TargetScope.exact_origin("https://app.acme.test"),
                    verified=True,
                ),
            )
            bd_boosted = ids_frontier_score(st_cracked, st_cracked.intents["int-authwall"])
            self.assertAlmostEqual(bd_boosted.realizability, 2.5, places=3)
            self.assertGreater(bd_boosted.total_score, bd_auth.total_score * 2.0)

    def test_closed_hypothesis_auto_prunes_open_intents_and_stall_guard_credits_refutation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = _open_temp_v4_store(tmp)
            art_contra = store.store_artifact(b"refuting negative control", label="refute")

            store.upsert_hypothesis(
                Hypothesis(
                    id="hyp-sqli-1",
                    target="https://app.acme.test/api/search",
                    title="SQLi in search q parameter",
                    mechanism="Unsanitized q concatenated into SQL WHERE clause",
                    status=HypothesisStatus.OPEN.value,
                )
            )
            store.upsert_intent(
                Intent(
                    id="int-hyp-unattempted",
                    title="Follow-up SQLi blind timing probe",
                    description="Unattempted child intent bound to hyp-sqli-1",
                    kind=IntentKind.DEEP_STRIKE.value,
                    target="https://app.acme.test/api/search",
                    hypothesis_id="hyp-sqli-1",
                )
            )
            # Refuting without contrary evidence MUST fail!
            with self.assertRaises(KernelError):
                store.upsert_hypothesis(
                    Hypothesis(
                        id="hyp-sqli-1",
                        target="https://app.acme.test/api/search",
                        title="SQLi in search q parameter",
                        mechanism="Unsanitized q concatenated into SQL WHERE clause",
                        status=HypothesisStatus.REFUTED.value,
                    )
                )

            # Create 2 zero-yield settled attempts first
            for idx in (1, 2):
                iid = f"int-zero-{idx}"
                store.upsert_intent(
                    Intent(
                        id=iid,
                        title=f"Zero yield probe {idx}",
                        description="Probes without findings or coverage",
                        kind=IntentKind.EXPLORE.value,
                        target="https://app.acme.test",
                    )
                )
                store.claim_intent(iid, f"w-{idx}", unix_millis() + 60_000)
                store.start_attempt(
                    Attempt(id=f"att-{idx}", intent_id=iid, worker_id=f"w-{idx}")
                )
                store.commit_settlement_cas(
                    attempt_id=f"att-{idx}",
                    intent_id=iid,
                    lease_owner=f"w-{idx}",
                    verdict={"kind": "recon_mapped", "summary": "No new surface"},
                    attempt_outcome=AttemptOutcome.COMPLETED.value,
                )

            sg_before = evaluate_stall_guard(store.load_state(), threshold=3)
            self.assertFalse(sg_before.stalled)
            self.assertEqual(sg_before.consecutive_zero_yield, 2)

            # Now refute `hyp-sqli-1` WITH contrary artifact:
            # 1) Auto-prunes `int-hyp-unattempted`
            # 2) Resets StallGuard consecutive_zero_yield to 0 (scientific progress!)
            st_refuted = store.upsert_hypothesis(
                Hypothesis(
                    id="hyp-sqli-1",
                    target="https://app.acme.test/api/search",
                    title="SQLi in search q parameter",
                    mechanism="Parameterized query confirmed by error/timing control",
                    status=HypothesisStatus.REFUTED.value,
                    contrary_artifacts=[art_contra.hash],
                )
            )
            pruned = st_refuted.intents["int-hyp-unattempted"]
            self.assertEqual(pruned.status, IntentStatus.PRUNED.value)
            self.assertEqual(pruned.prune_reason, "hypothesis_closed:hyp-sqli-1:refuted")

            sg_after_refute = evaluate_stall_guard(st_refuted, threshold=3)
            self.assertFalse(sg_after_refute.stalled)
            self.assertEqual(sg_after_refute.consecutive_zero_yield, 0)
            self.assertEqual(sg_after_refute.progress_signals["refuted_hypotheses"], 1)

            # Now add 3 consecutive zero-yield attempts -> StallGuard MUST trip!
            for idx in (3, 4, 5):
                iid = f"int-zero-{idx}"
                store.upsert_intent(
                    Intent(
                        id=iid,
                        title=f"Zero yield probe {idx}",
                        description="Zero progress repeat",
                        kind=IntentKind.EXPLORE.value,
                        target="https://app.acme.test",
                    )
                )
                store.claim_intent(iid, f"w-{idx}", unix_millis() + 60_000)
                store.start_attempt(
                    Attempt(id=f"att-{idx}", intent_id=iid, worker_id=f"w-{idx}")
                )
                store.commit_settlement_cas(
                    attempt_id=f"att-{idx}",
                    intent_id=iid,
                    lease_owner=f"w-{idx}",
                    verdict={"kind": "recon_mapped", "summary": "Repeated no-op"},
                    attempt_outcome=AttemptOutcome.COMPLETED.value,
                )

            sg_tripped = evaluate_stall_guard(store.load_state(), threshold=3)
            self.assertTrue(sg_tripped.stalled)
            self.assertEqual(sg_tripped.consecutive_zero_yield, 3)


if __name__ == "__main__":
    unittest.main()
