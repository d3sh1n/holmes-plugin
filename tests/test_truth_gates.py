"""Tests for Holmes P2 Risk Gate #1, Truth Gate #3, lease-fenced CAS settlement,
orphaned attempt recovery, and live dual-generation golden compatibility against
real Rust `holmes-v4` binary and real V3 `casebook.py verify`.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from core.gates import (
    LeaseFenceError,
    audit_narrowed_verdict,
    canonical_path_variants,
    check_clean_room_intel_query,
    check_target_egress_gate,
    try_mechanical_presettlement,
)
from core.ledger.router import DualLedgerStore
from core.models import (
    ActorRole,
    Attempt,
    AttemptOutcome,
    AttemptStatus,
    CapabilityContract,
    CapabilityFamily,
    CapabilityPredicate,
    CognitionNote,
    CoverageEvidenceLevel,
    CrossOriginTrustEdge,
    DenialKind,
    EndpointSignal,
    ExecutionRecord,
    Gap,
    GapStatus,
    Intent,
    IntentKind,
    IntentStatus,
    OpaqueBlockerKind,
    PrerequisiteSet,
    Primitive,
    RiskCoverageEntry,
    RiskCoverageOutcome,
    TargetScope,
    default_boundary_policy,
    unix_millis,
)

RUST_HOLMES_BIN = Path(
    os.environ.get("HOLMES_V4_BIN")
    or (Path(__file__).resolve().parents[2] / "holmes-v4" / "target" / "release" / "holmes")
)
V3_CASEBOOK_CLI = Path(
    os.environ.get("HOLMES_V3_CASEBOOK")
    or (Path.home() / ".gemini" / "config" / "skills" / "holmes-pentest" / "scripts" / "casebook.py")
)


class TestTruthAndRiskGates(unittest.TestCase):
    def test_risk_gate_canonical_path_bypass_and_deny_before_scope(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            policy = default_boundary_policy()
            policy["deny_rules"] = [
                {
                    "id": "deny-admin",
                    "label": "Admin panel off-limits",
                    "path_pattern": "/admin/*",
                    "host": None,
                    "reason": "Explicit scope exclusion",
                    "source": "operator",
                    "created_at_ms": 1,
                    "active": True,
                }
            ]
            store = DualLedgerStore.open_case(
                case_dir=Path(tmp) / "case",
                case_id="case-rg1",
                objective="Test Risk Gate #1 canonicalization",
                targets=[{"kind": "web_origin", "origin": "https://shop.acme.test"}],
                policy=policy,
            )
            state = store.load_state()

            # All classic bypass encodings must normalize to `/admin/...` and trigger `policy_denied`
            bypass_paths = [
                "https://shop.acme.test/%2e%2e/admin/users",
                "https://shop.acme.test/public/..;/admin/delete",
                "https://shop.acme.test/%252e%252e%252fadmin/export",
                "https://shop.acme.test/%u0061dmin/panel",
                "https://shop.acme.test/public/..%00/admin/keys",
                "https://shop.acme.test/public/..\\admin\\secret",
            ]
            for url in bypass_paths:
                dec = check_target_egress_gate(state, url)
                self.assertFalse(dec.allowed, f"expected DENY for {url}, variants={dec.canonical_variants}")
                self.assertEqual(dec.denial_kind, DenialKind.POLICY_DENIED.value, f"wrong denial for {url}")

            # Verify DenyRule runs BEFORE Scope (even out-of-scope host matching `/admin/*` gets policy_denied)
            oos_admin = check_target_egress_gate(state, "https://other.invalid/admin/reset")
            self.assertFalse(oos_admin.allowed)
            self.assertEqual(oos_admin.denial_kind, DenialKind.POLICY_DENIED.value)

            # Normal in-scope non-denied URL passes
            ok = check_target_egress_gate(state, "https://shop.acme.test/api/v1/items")
            self.assertTrue(ok.allowed)

            # Direct canonical_path_variants check
            vars_double = canonical_path_variants("/%252e%252e%252fadmin%00;v=1/keys")
            self.assertIn("/admin/keys", vars_double)

    def test_risk_gate_sms_phone_block_and_synthetic_allow(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = DualLedgerStore.open_case(
                case_dir=Path(tmp) / "case",
                case_id="case-sms",
                objective="Test SMS real-phone protection",
                targets=[{"kind": "web_origin", "origin": "https://auth.acme.test"}],
            )
            state = store.load_state()

            # Real mobile phone MUST be blocked
            dec_real = check_target_egress_gate(
                state,
                "https://auth.acme.test/api/v1/send-sms",
                method="POST",
                body=json.dumps({"phone": "13812345678"}),
            )
            self.assertFalse(dec_real.allowed)
            self.assertEqual(dec_real.denial_kind, DenialKind.SMS_BLOCKED.value)

            dec_intl = check_target_egress_gate(
                state,
                "https://auth.acme.test/api/v1/otp?mobile=%2B8613912345678",
                method="GET",
            )
            self.assertFalse(dec_intl.allowed)
            self.assertEqual(dec_intl.denial_kind, DenialKind.SMS_BLOCKED.value)

            # Synthetic test phone `10000000000` MUST be allowed
            dec_syn = check_target_egress_gate(
                state,
                "https://auth.acme.test/api/v1/send-sms",
                method="POST",
                body=json.dumps({"phone": "10000000000"}),
            )
            self.assertTrue(dec_syn.allowed, f"synthetic phone unexpectedly blocked: {dec_syn.reason}")

    def test_risk_gate_five_scopes_and_clean_room_intel(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo_dir = Path(tmp) / "target_repo"
            repo_dir.mkdir()
            in_repo_file = repo_dir / "app.py"
            in_repo_file.write_text("print('ok')\n", encoding="utf-8")
            outside_file = Path(tmp) / "secret.txt"
            outside_file.write_text("secret\n", encoding="utf-8")

            store = DualLedgerStore.open_case(
                case_dir=Path(tmp) / "case",
                case_id="case-scopes",
                objective="Test 5 TargetSpec scopes and clean-room intel gate",
                targets=[
                    {"kind": "web_origin", "origin": "https://portal.acme-corp.test"},
                    {
                        "kind": "domain_wildcard",
                        "pattern": "*.svc.acme-corp.test",
                        "exclude_hosts": ["prod-pay.svc.acme-corp.test"],
                    },
                    {"kind": "host_port", "host": "grpc.internal.test", "port": 8443},
                    {"kind": "cidr", "cidr": "10.42.0.0/24"},
                    {"kind": "repo_path", "id": "repo-1", "path": str(repo_dir)},
                    {"kind": "organization", "id": "org-acme", "name": "AcmeFinTech"},
                ],
            )
            state = store.load_state()
            state.program_name = "AcmeBounty2026"

            # 1. WebOrigin
            self.assertTrue(check_target_egress_gate(state, "https://portal.acme-corp.test/login").allowed)
            self.assertFalse(check_target_egress_gate(state, "https://evil.other.test/login").allowed)
            # 2. DomainWildcard + exclude_hosts
            self.assertTrue(check_target_egress_gate(state, "https://dev.svc.acme-corp.test/api").allowed)
            self.assertFalse(
                check_target_egress_gate(state, "https://prod-pay.svc.acme-corp.test/api").allowed
            )
            # 3. HostPort
            self.assertTrue(check_target_egress_gate(state, "https://grpc.internal.test:8443/v1").allowed)
            self.assertFalse(check_target_egress_gate(state, "https://grpc.internal.test:9000/v1").allowed)
            # 4. CIDR
            self.assertTrue(check_target_egress_gate(state, "http://10.42.0.15/status").allowed)
            self.assertFalse(check_target_egress_gate(state, "http://10.43.0.15/status").allowed)
            # 5. RepoPath
            self.assertTrue(
                check_target_egress_gate(state, str(in_repo_file), action_kind="local_analysis").allowed
            )
            self.assertFalse(
                check_target_egress_gate(state, str(outside_file), action_kind="local_analysis").allowed
            )

            # Clean-Room Intel Gate
            self.assertFalse(
                check_clean_room_intel_query(state, "portal.acme-corp.test SSRF writeup").allowed
            )
            self.assertFalse(
                check_clean_room_intel_query(state, "AcmeFinTech oauth misconfiguration").allowed
            )
            self.assertFalse(
                check_clean_room_intel_query(state, "AcmeBounty2026 scope bypass").allowed
            )
            self.assertFalse(
                check_clean_room_intel_query(state, "internal 10.42.0.55 redis auth").allowed
            )
            self.assertFalse(
                check_clean_room_intel_query(
                    state, "Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhZG1pbiJ9.sig decode"
                ).allowed
            )
            # Generic technical CVE query passes
            self.assertTrue(
                check_clean_room_intel_query(state, "Spring Cloud Gateway SpEL CVE-2022-22947").allowed
            )

    def test_truth_gate_3_ownerless_403_downgraded_and_soft200_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = DualLedgerStore.open_case(
                case_dir=Path(tmp) / "case",
                case_id="case-tg3-ownerless",
                objective="Verify Truth Gate #3 ownerless 403 & Soft-200 rejection",
                targets=[{"kind": "web_origin", "origin": "https://api.acme.test"}],
            )
            store.upsert_intent(
                Intent(
                    id="int-idor-orders",
                    title="Test IDOR on GET /api/orders/{id}",
                    description="Check cross-user access control on orders",
                    kind=IntentKind.DEEP_STRIKE.value,
                    target="https://api.acme.test/api/orders/{id}",
                    risk_area="idor_bac",
                )
            )
            store.claim_intent("int-idor-orders", "worker-1", unix_millis() + 60_000)
            store.start_attempt(
                Attempt(id="att-1", intent_id="int-idor-orders", worker_id="worker-1")
            )

            # Record an ownerless 403 wire probe (NO Owner 2xx baseline!)
            art_403 = store.store_artifact(b'HTTP/1.1 403 Forbidden\n{"err":"denied"}', label="403")
            store.record_execution(
                ExecutionRecord(
                    id="exec-403",
                    actor=ActorRole.WORKER.value,
                    actor_id="worker-1",
                    tool="http_request",
                    target="https://api.acme.test/api/orders/1002",
                    args_preview="GET /api/orders/1002",
                    artifact_hashes=[art_403.hash],
                    intent_id="int-idor-orders",
                    attempt_id="att-1",
                    endpoint={
                        "origin": "https://api.acme.test",
                        "path_template": "/api/orders/{id}",
                        "method": "GET",
                        "role": "attacker",
                        "status": 403,
                        "signal": EndpointSignal.AUTH_WALL.value,
                        "on_wire": True,
                        "artifact_hash": art_403.hash,
                    },
                )
            )

            # 0-Token mechanical pre-settlement MUST classify as Opaque(missing_owner_control)
            st = store.load_state()
            pre = try_mechanical_presettlement(st, st.intents["int-idor-orders"], "att-1")
            self.assertIsNotNone(pre)
            assert pre is not None
            self.assertEqual(pre.verdict["kind"], "opaque")
            self.assertEqual(pre.verdict["blocker"], OpaqueBlockerKind.MISSING_OWNER_CONTROL.value)

            # Also record a Soft-200 `business_denied` response and try using it as Owner baseline -> MUST FAIL!
            art_soft200 = store.store_artifact(
                b'HTTP/1.1 200 OK\n{"code":40301,"msg":"no permission"}', label="soft200"
            )
            store.record_execution(
                ExecutionRecord(
                    id="exec-soft200",
                    actor=ActorRole.WORKER.value,
                    actor_id="worker-1",
                    tool="http_request",
                    target="https://api.acme.test/api/orders/1002",
                    args_preview="GET /api/orders/1002",
                    artifact_hashes=[art_soft200.hash],
                    intent_id="int-idor-orders",
                    attempt_id="att-1",
                    endpoint={
                        "origin": "https://api.acme.test",
                        "path_template": "/api/orders/{id}",
                        "method": "GET",
                        "role": "owner",
                        "status": 200,
                        "signal": EndpointSignal.ALLOWED.value,
                        "business_code": "40301",
                        "envelope_verdict": "business_denied",
                        "on_wire": True,
                        "artifact_hash": art_soft200.hash,
                    },
                )
            )

            # Worker falsely claims Narrowed backed by Soft-200 -> Truth Gate #3 MUST reject & downgrade!
            res = store.commit_settlement_cas(
                attempt_id="att-1",
                intent_id="int-idor-orders",
                lease_owner="worker-1",
                verdict={
                    "kind": "narrowed",
                    "guard_evidence_hashes": [art_403.hash],
                    "owner_control_artifact_hash": art_soft200.hash,
                    "inferred_guard_mechanism": "RBAC check blocks cross-user read",
                },
                risk_coverage=[
                    RiskCoverageEntry(
                        surface_key="https://api.acme.test/api/orders/{id}",
                        risk_area="idor_bac",
                        outcome=RiskCoverageOutcome.RULED_OUT.value,
                        reason="403 returned",
                        artifact_hashes=[art_403.hash],
                        owner_control_artifact_hash=art_soft200.hash,
                        recorded_by="worker-1",
                    )
                ],
            )
            assert res.audit is not None
            self.assertFalse(res.audit.approved)
            self.assertEqual(res.final_verdict["kind"], "opaque")
            self.assertEqual(res.final_verdict["blocker"], OpaqueBlockerKind.MISSING_OWNER_CONTROL.value)
            # Coverage MUST be downgraded to `needs_follow_up` -> `CoverageEvidenceLevel.INCONCLUSIVE`
            cov_level = res.state.evaluate_surface_coverage_level(
                "https://api.acme.test/api/orders/{id}", "idor_bac"
            )
            self.assertEqual(cov_level, CoverageEvidenceLevel.INCONCLUSIVE)
            # Intent parked + open Gap spawned
            self.assertEqual(res.state.intents["int-idor-orders"].status, IntentStatus.PARKED.value)
            self.assertTrue(
                any(g.status == GapStatus.OPEN.value for g in res.state.gaps.values()),
                "expected open Gap spawned for missing owner control",
            )

    def test_truth_gate_3_csrf_asymmetry_vs_symmetric_narrowed_and_open_seams(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = DualLedgerStore.open_case(
                case_dir=Path(tmp) / "case",
                case_id="case-tg3-sym",
                objective="Verify Truth Gate #3 request symmetry & open_seams spawn",
                targets=[{"kind": "web_origin", "origin": "https://api.acme.test"}],
            )
            store.upsert_intent(
                Intent(
                    id="int-transfer-bac",
                    title="Test cross-tenant POST /api/transfer",
                    description="Check tenant isolation on transfer endpoint",
                    kind=IntentKind.DEEP_STRIKE.value,
                    target="https://api.acme.test/api/transfer",
                    risk_area="idor_bac",
                    priority=130,
                )
            )
            store.claim_intent("int-transfer-bac", "w-sym", unix_millis() + 60_000)
            store.start_attempt(
                Attempt(id="att-sym", intent_id="int-transfer-bac", worker_id="w-sym")
            )

            art_owner = store.store_artifact(b'{"code":0,"transfer_id":"tx-1"}', label="owner-200")
            art_asym = store.store_artifact(b'{"error":"invalid csrf"}', label="asym-403")
            art_sym = store.store_artifact(b'{"error":"forbidden tenant"}', label="sym-403")

            # Physical-anchor Owner 2xx baseline WITH `x-csrf-token` and body keys `amount`, `to_id`
            store.record_execution(
                ExecutionRecord(
                    id="exec-owner",
                    actor=ActorRole.WORKER.value,
                    actor_id="w-sym",
                    tool="http_request",
                    target="https://api.acme.test/api/transfer",
                    args_preview="POST /api/transfer (owner)",
                    artifact_hashes=[art_owner.hash],
                    attempt_id="att-sym",
                    endpoint={
                        "origin": "https://api.acme.test",
                        "path_template": "/api/transfer",
                        "method": "POST",
                        "role": "owner",
                        "status": 200,
                        "signal": EndpointSignal.ALLOWED.value,
                        "envelope_verdict": "business_success",
                        "calibration_source": "physical_anchor",
                        "req_headers_present": ["Authorization", "Content-Type", "X-CSRF-Token"],
                        "req_body_keys": ["amount", "to_id"],
                        "on_wire": True,
                        "artifact_hash": art_owner.hash,
                    },
                )
            )
            # Asymmetric attacker probe MISSING `X-CSRF-Token`
            store.record_execution(
                ExecutionRecord(
                    id="exec-asym",
                    actor=ActorRole.WORKER.value,
                    actor_id="w-sym",
                    tool="http_request",
                    target="https://api.acme.test/api/transfer",
                    args_preview="POST /api/transfer (attacker no csrf)",
                    artifact_hashes=[art_asym.hash],
                    attempt_id="att-sym",
                    endpoint={
                        "origin": "https://api.acme.test",
                        "path_template": "/api/transfer",
                        "method": "POST",
                        "role": "attacker",
                        "status": 403,
                        "signal": EndpointSignal.AUTH_WALL.value,
                        "req_headers_present": ["Authorization", "Content-Type"],
                        "req_body_keys": ["amount", "to_id"],
                        "on_wire": True,
                        "artifact_hash": art_asym.hash,
                    },
                )
            )
            # Symmetric attacker probe WITH `X-CSRF-Token` and same body keys
            store.record_execution(
                ExecutionRecord(
                    id="exec-sym",
                    actor=ActorRole.WORKER.value,
                    actor_id="w-sym",
                    tool="http_request",
                    target="https://api.acme.test/api/transfer",
                    args_preview="POST /api/transfer (attacker symmetric)",
                    artifact_hashes=[art_sym.hash],
                    attempt_id="att-sym",
                    endpoint={
                        "origin": "https://api.acme.test",
                        "path_template": "/api/transfer",
                        "method": "POST",
                        "role": "attacker",
                        "status": 403,
                        "signal": EndpointSignal.AUTH_WALL.value,
                        "req_headers_present": ["Authorization", "Content-Type", "X-CSRF-Token"],
                        "req_body_keys": ["amount", "to_id"],
                        "on_wire": True,
                        "artifact_hash": art_sym.hash,
                    },
                )
            )

            # 1. Asymmetric probe MUST be rejected and downgraded to `csrf_or_signature`
            st = store.load_state()
            asym_audit = audit_narrowed_verdict(
                st,
                st.intents["int-transfer-bac"],
                {
                    "kind": "narrowed",
                    "guard_evidence_hashes": [art_asym.hash],
                    "owner_control_artifact_hash": art_owner.hash,
                    "inferred_guard_mechanism": "Tenant guard",
                },
            )
            self.assertFalse(asym_audit.approved)
            self.assertEqual(asym_audit.downgraded_blocker, OpaqueBlockerKind.CSRF_OR_SIGNATURE.value)

            # 2. Symmetric probe passes Truth Gate #3 -> RuledOut + spawns `open_seams` child intent!
            res = store.commit_settlement_cas(
                attempt_id="att-sym",
                intent_id="int-transfer-bac",
                lease_owner="w-sym",
                verdict={
                    "kind": "narrowed",
                    "guard_evidence_hashes": [art_sym.hash],
                    "owner_control_artifact_hash": art_owner.hash,
                    "inferred_guard_mechanism": "Server validates JWT tenant_id against source account",
                    "open_seams": ["Test batch transfer endpoint /api/transfer/batch for missing tenant check"],
                },
            )
            assert res.audit is not None
            self.assertTrue(res.audit.approved)
            self.assertEqual(
                res.state.evaluate_surface_coverage_level(
                    "https://api.acme.test/api/transfer", "idor_bac"
                ),
                CoverageEvidenceLevel.RULED_OUT,
            )
            self.assertEqual(len(res.spawned_child_intent_ids), 1)
            child = res.state.intents[res.spawned_child_intent_ids[0]]
            self.assertEqual(child.parent_intent_id, "int-transfer-bac")
            self.assertEqual(child.seam_depth, 1)

    def test_zombie_worker_lease_fence_zero_partial_writes_and_orphan_recovery(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = DualLedgerStore.open_case(
                case_dir=Path(tmp) / "case",
                case_id="case-lease-fence",
                objective="Verify zombie lease fence & orphan attempt recovery",
                targets=[{"kind": "web_origin", "origin": "https://api.acme.test"}],
            )
            store.upsert_intent(
                Intent(
                    id="int-lease-1",
                    title="Target intent for lease handover",
                    description="Verify lease takeover fencing",
                    kind=IntentKind.DEEP_STRIKE.value,
                    target="https://api.acme.test/api/items",
                )
            )
            now = unix_millis()
            # Worker A claims with an already-expired lease
            store.claim_intent("int-lease-1", "worker-A", now - 5_000)
            store.start_attempt(
                Attempt(id="att-A", intent_id="int-lease-1", worker_id="worker-A", started_at_ms=now - 10_000)
            )

            # Orphan recovery releases expired lease and marks att-A as outcome_unknown
            recovered = store.recover_orphaned_attempts(now_ms=now)
            self.assertEqual(len(recovered), 1)
            self.assertEqual(recovered[0]["intent_id"], "int-lease-1")
            st_rec = store.load_state()
            self.assertEqual(st_rec.intents["int-lease-1"].status, IntentStatus.OPEN.value)
            self.assertEqual(st_rec.intents["int-lease-1"].escalation_tier, 1)
            self.assertEqual(st_rec.attempts["att-A"].outcome, AttemptOutcome.OUTCOME_UNKNOWN.value)

            # Worker B legitimately takes over the lease
            store.claim_intent("int-lease-1", "worker-B", now + 60_000)
            store.start_attempt(
                Attempt(id="att-B", intent_id="int-lease-1", worker_id="worker-B", started_at_ms=now)
            )
            st_before_zombie = store.load_state()
            rev_before = st_before_zombie.revision

            # Stale Zombie Worker A tries to commit settlement with coverage + gap + note -> MUST FAIL with ZERO writes!
            with self.assertRaises(LeaseFenceError):
                store.commit_settlement_cas(
                    attempt_id="att-A",
                    intent_id="int-lease-1",
                    lease_owner="worker-A",
                    verdict={"kind": "recon_mapped", "summary": "Zombie write"},
                    risk_coverage=[
                        RiskCoverageEntry(
                            surface_key="https://api.acme.test/api/items",
                            risk_area="idor_bac",
                            outcome=RiskCoverageOutcome.NO_ISSUE_OBSERVED.value,
                            reason="Zombie coverage",
                            recorded_by="worker-A",
                        )
                    ],
                    gaps=[
                        Gap(
                            id="gap-zombie",
                            target="https://api.acme.test",
                            description="Zombie gap",
                            required_capability="auth_session",
                        )
                    ],
                    recon_notes=[CognitionNote(id="note-zombie", content="Zombie note")],
                )

            st_after_zombie = store.load_state()
            self.assertEqual(st_after_zombie.revision, rev_before)
            self.assertEqual(len(st_after_zombie.risk_coverage), 0)
            self.assertNotIn("gap-zombie", st_after_zombie.gaps)
            self.assertNotIn("note-zombie", st_after_zombie.notes)
            self.assertEqual(st_after_zombie.intents["int-lease-1"].claimed_by, "worker-B")

    @unittest.skipUnless(RUST_HOLMES_BIN.is_file(), "Rust holmes-v4 release binary not present")
    def test_v4_p2_events_golden_compatibility_with_real_rust_holmes(self) -> None:
        """All P2 V4 events (`attempt_started`, `capability_contract_bound`, `prerequisite_set_bound`,
        `cross_origin_trust_edge_upserted`, `attempt_settlement_committed`) must parse cleanly in
        real Rust `holmes status` & `holmes report json`!"""
        with tempfile.TemporaryDirectory() as tmp:
            case_dir = Path(tmp) / "p2-rust-golden"
            store = DualLedgerStore.open_case(
                case_dir=case_dir,
                case_id="case-p2-rust-golden",
                objective="Verify P2 V4 events against real Rust holmes-v4 binary",
                targets=[
                    {"kind": "web_origin", "origin": "https://app.golden.test"},
                    {"kind": "web_origin", "origin": "https://idp.golden.test"},
                ],
                ledger_format="v4",
            )
            art_owner = store.store_artifact(b'{"ok":true,"id":42}', label="owner-200")
            art_guard = store.store_artifact(b'{"error":"forbidden"}', label="guard-403")

            store.record_primitive(
                Primitive(
                    id="prim-sso-1",
                    kind="auth_session",
                    target="https://idp.golden.test",
                    summary="Verified IdP SSO session",
                    artifact_hashes=[art_owner.hash],
                    verified=True,
                )
            )
            store.bind_capability_contract(
                "prim-sso-1",
                CapabilityContract(
                    family=CapabilityFamily("auth_session"),
                    target_scope=TargetScope.exact_origin("https://idp.golden.test"),
                    attributes={"role": "owner"},
                    verified=True,
                    credential_epoch=0,
                ),
            )
            store.upsert_trust_edge(
                "te-golden-sso",
                CrossOriginTrustEdge(
                    trust_kind="idp_to_relying_party",
                    idp_origin="https://idp.golden.test",
                    relying_origins=["https://app.golden.test"],
                ),
            )
            store.upsert_intent(
                Intent(
                    id="int-golden-1",
                    title="Verify tenant guard on /api/docs/42",
                    description="Differential owner vs attacker check",
                    kind=IntentKind.DEEP_STRIKE.value,
                    target="https://app.golden.test/api/docs/{id}",
                    risk_area="idor_bac",
                    priority=140,
                )
            )
            store.bind_prerequisite_set(
                "intent",
                "int-golden-1",
                PrerequisiteSet(
                    all_of=[
                        CapabilityPredicate(
                            family=CapabilityFamily("auth_session"),
                            target_scope=TargetScope.exact_origin("https://app.golden.test"),
                            required_attributes={"role": "owner"},
                        )
                    ]
                ),
            )
            store.claim_intent("int-golden-1", "worker-golden", unix_millis() + 60_000)
            store.start_attempt(
                Attempt(
                    id="att-golden-1",
                    intent_id="int-golden-1",
                    worker_id="worker-golden",
                    started_at_ms=unix_millis(),
                )
            )
            store.record_execution(
                ExecutionRecord(
                    id="exec-g-owner",
                    actor=ActorRole.WORKER.value,
                    actor_id="worker-golden",
                    tool="http_request",
                    target="https://app.golden.test/api/docs/42",
                    args_preview="GET /api/docs/42 (owner)",
                    artifact_hashes=[art_owner.hash],
                    attempt_id="att-golden-1",
                    endpoint={
                        "origin": "https://app.golden.test",
                        "path_template": "/api/docs/{id}",
                        "method": "GET",
                        "role": "owner",
                        "status": 200,
                        "signal": EndpointSignal.ALLOWED.value,
                        "envelope_verdict": "business_success",
                        "calibration_source": "physical_anchor",
                        "req_headers_present": ["Authorization"],
                        "on_wire": True,
                        "artifact_hash": art_owner.hash,
                    },
                )
            )
            store.record_execution(
                ExecutionRecord(
                    id="exec-g-guard",
                    actor=ActorRole.WORKER.value,
                    actor_id="worker-golden",
                    tool="http_request",
                    target="https://app.golden.test/api/docs/42",
                    args_preview="GET /api/docs/42 (attacker)",
                    artifact_hashes=[art_guard.hash],
                    attempt_id="att-golden-1",
                    endpoint={
                        "origin": "https://app.golden.test",
                        "path_template": "/api/docs/{id}",
                        "method": "GET",
                        "role": "attacker",
                        "status": 403,
                        "signal": EndpointSignal.AUTH_WALL.value,
                        "req_headers_present": ["Authorization"],
                        "on_wire": True,
                        "artifact_hash": art_guard.hash,
                    },
                )
            )
            res = store.commit_settlement_cas(
                attempt_id="att-golden-1",
                intent_id="int-golden-1",
                lease_owner="worker-golden",
                verdict={
                    "kind": "narrowed",
                    "guard_evidence_hashes": [art_guard.hash],
                    "owner_control_artifact_hash": art_owner.hash,
                    "inferred_guard_mechanism": "Server checks doc.owner_id == session.user_id",
                    "open_seams": ["Check export endpoint /api/docs/42/export"],
                },
            )
            assert res.audit is not None
            self.assertTrue(res.audit.approved)

            # Verify with REAL Rust `holmes status` and `holmes report json`!
            proc_status = subprocess.run(
                [str(RUST_HOLMES_BIN), "status", str(case_dir)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(
                proc_status.returncode,
                0,
                f"Rust holmes status failed:\nSTDOUT: {proc_status.stdout}\nSTDERR: {proc_status.stderr}",
            )
            proc_report = subprocess.run(
                [str(RUST_HOLMES_BIN), "report", str(case_dir), "--format", "json"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(
                proc_report.returncode,
                0,
                f"Rust holmes report json failed:\nSTDOUT: {proc_report.stdout}\nSTDERR: {proc_report.stderr}",
            )

    @unittest.skipUnless(V3_CASEBOOK_CLI.is_file(), "V3 casebook.py not present")
    def test_v3_p2_settlement_and_lease_fence_passes_casebook_verify(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            v3_dir = Path(tmp) / "v3-p2-case"
            init_proc = subprocess.run(
                [
                    sys.executable,
                    str(V3_CASEBOOK_CLI),
                    "init",
                    str(v3_dir),
                    "--case-id",
                    "v3-p2-test",
                    "--target",
                    "https://legacy.acme.test",
                    "--mode",
                    "black-box",
                    "--engagement",
                    "private-authorized",
                    "--goal",
                    "Verify V3 P2 lease fence and settlement compatibility",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(init_proc.returncode, 0, init_proc.stderr)

            store = DualLedgerStore.attach(v3_dir)
            assert store.v3 is not None
            st_ev = store.v3.add_step(
                "Map legacy order export routes", kind="discovery", external=False
            )
            step_id = str(st_ev["payload"]["id"])
            store.claim_intent(step_id, "v3-worker-1", unix_millis() + 60_000)

            # Wrong worker fenced out on V3 too!
            with self.assertRaises(LeaseFenceError):
                store.commit_settlement_cas(
                    attempt_id="att-v3-zombie",
                    intent_id=step_id,
                    lease_owner="v3-zombie",
                    verdict={"kind": "recon_mapped", "summary": "Should not write"},
                )

            # Right worker settles cleanly on V3
            res = store.commit_settlement_cas(
                attempt_id="att-v3-1",
                intent_id=step_id,
                lease_owner="v3-worker-1",
                verdict={"kind": "recon_mapped", "summary": "Mapped export routes cleanly"},
                outcome_summary="Mapped export routes cleanly",
            )
            self.assertEqual(res.state.intents[step_id].status, IntentStatus.COMPLETED.value)

            verify_proc = subprocess.run(
                [sys.executable, str(V3_CASEBOOK_CLI), "verify", str(v3_dir)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(verify_proc.returncode, 0, verify_proc.stderr)
            verify_out = json.loads(verify_proc.stdout)
            self.assertTrue(verify_out.get("ok"), f"V3 casebook verify failed: {verify_out}")

    def test_claim_hash_decoupling_blind_bundle_and_tier1_guard(self) -> None:
        from core.gates import (
            Tier1ReplayResult,
            build_blind_bundle,
            propose_finding_with_preflight,
            record_finding_verification,
        )
        from core.models import Finding, FindingClaimKind, FindingClass, FindingStatus, KernelError

        with tempfile.TemporaryDirectory() as tmp:
            repo_dir = Path(tmp) / "repo"
            repo_dir.mkdir()
            src_file = repo_dir / "service.py"
            src_file.write_text(
                "def get_invoice(req, invoice_id):\n"
                "    # missing tenant filter\n"
                "    return db.fetch(invoice_id)\n",
                encoding="utf-8",
            )

            store = DualLedgerStore.open_case(
                case_dir=Path(tmp) / "case-tg2",
                case_id="case-tg2",
                objective="Verify claim hash decoupling and BlindBundle field filtering",
                targets=[{"kind": "repo_path", "id": "repo-main", "path": str(repo_dir)}],
            )
            art = store.store_artifact(b"code review slice", label="slice")

            f1 = Finding(
                id="finding-static-1",
                title="UNIQUE_NARRATIVE_TITLE_DO_NOT_LEAK",
                finding_class=FindingClass.BROKEN_ACCESS_CONTROL.value,
                severity_candidate="high",
                claim_kind=FindingClaimKind.READ.value,
                claim="service.py:1-3 fetches invoice without tenant scope check",
                target="repo:repo-main/service.py",
                summary="UNIQUE_NARRATIVE_SUMMARY_DO_NOT_LEAK",
                impact="UNIQUE_NARRATIVE_IMPACT_DO_NOT_LEAK",
                artifact_hashes=[art.hash],
                verification={
                    "kind": "static_code_proof",
                    "repo_target_id": "repo-main",
                    "file_path": "service.py",
                    "start_line": 1,
                    "end_line": 3,
                    "dataflow_summary": "invoice_id flows directly to db.fetch",
                },
            )
            prop = propose_finding_with_preflight(store, f1, run_hot_preflight=True)
            self.assertTrue(prop["ok"])
            self.assertTrue(prop["preflight_diagnostic"]["passed"])
            orig_claim_hash = prop["canonical_claim_hash"]

            bundle = build_blind_bundle(store, "finding-static-1", run_tier1=True)
            bundle_json = json.dumps(bundle, ensure_ascii=False)
            self.assertNotIn("UNIQUE_NARRATIVE_TITLE_DO_NOT_LEAK", bundle_json)
            self.assertNotIn("UNIQUE_NARRATIVE_SUMMARY_DO_NOT_LEAK", bundle_json)
            self.assertNotIn("UNIQUE_NARRATIVE_IMPACT_DO_NOT_LEAK", bundle_json)
            self.assertNotIn("severity_candidate", bundle_json)
            self.assertTrue(bundle["tier1_passed"])

            failed_tier1 = Tier1ReplayResult(
                passed=False,
                outcome="falsified",
                summary="Simulated replay failure",
                verification_hash=f1.verification_hash(),
            )
            with self.assertRaises(KernelError):
                record_finding_verification(
                    store,
                    "finding-static-1",
                    outcome="verified",
                    summary="Attempt to override failed check",
                    tier1_result=failed_tier1,
                )

            ver_res = record_finding_verification(
                store,
                "finding-static-1",
                outcome="verified",
                summary="Confirmed static slice",
            )
            self.assertEqual(ver_res["finding_status"], FindingStatus.VERIFIED.value)

            assert store.v4 is not None
            st_editorial = store.v4.append_event(
                {
                    "type": "finding_curated",
                    "patch": {
                        "finding_id": "finding-static-1",
                        "title": "Updated editorial title",
                        "class": FindingClass.PRIVILEGE_ESCALATION.value,
                    },
                }
            )
            f_ed = st_editorial.findings["finding-static-1"]
            self.assertEqual(f_ed.canonical_claim_hash(), orig_claim_hash)
            self.assertEqual(f_ed.status, FindingStatus.VERIFIED.value)

            st_semantic = store.v4.append_event(
                {
                    "type": "finding_curated",
                    "patch": {
                        "finding_id": "finding-static-1",
                        "claim": "Changed semantic claim predicate",
                    },
                }
            )
            f_sem = st_semantic.findings["finding-static-1"]
            self.assertNotEqual(f_sem.canonical_claim_hash(), orig_claim_hash)
            self.assertEqual(f_sem.status, FindingStatus.CANDIDATE.value)

    def test_mind_palace_redaction_acl_ttl_and_report_dedup_sarif(self) -> None:
        from core.harness.holmes_harness import save_auth_profile
        from core.mind_palace import EPISTEMIC_PRIOR_NOTICE, EpisodicCard, MindPalaceStore
        from core.models import DeferredDirection, Finding, FindingClass, FindingStatus, KernelError
        from core.report import curate_and_merge_findings, export_report

        with tempfile.TemporaryDirectory() as tmp:
            palace_dir = Path(tmp) / "palace"
            mp = MindPalaceStore(palace_dir)
            now = unix_millis()

            bad_card = EpisodicCard(
                id="card-leak",
                title="Inline header card",
                finding_class=FindingClass.WEB_API.value,
                mechanism="Uses Authorization: Bearer dummy_fixture_token_1234567890",
                invariant_pattern="Header check",
                verification_hint="Verify header behavior",
                source_case_id="case-1",
                published_at_ms=now,
            )
            with self.assertRaises(KernelError):
                mp.publish_card(bad_card)

            host_leak_card = EpisodicCard(
                id="card-host-leak",
                title="Target host leak",
                finding_class=FindingClass.WEB_API.value,
                mechanism="Route on internal.corp-target.test omits check",
                invariant_pattern="Tenant boundary",
                verification_hint="Compare baseline",
                source_case_id="case-1",
                published_at_ms=now,
            )
            with self.assertRaises(KernelError):
                mp.publish_card(host_leak_card, forbidden_hosts=["internal.corp-target.test"])

            clean_card = EpisodicCard(
                id="card-clean-1",
                title="Async state check pattern",
                finding_class=FindingClass.BUSINESS_LOGIC_FLAW.value,
                mechanism="Worker queue processes item without re-checking order state CAS",
                invariant_pattern="State transition enforces atomic CAS",
                verification_hint="Compare pre/post state via readback GET",
                tags=["cas", "workflow"],
                source_case_id="case-src",
                published_at_ms=now,
            )
            mp.publish_card(clean_card, allowed_case_ids=["case-allowed"], ttl_ms=60_000, now_ms=now)

            self.assertEqual(len(mp.search(text="atomic CAS", current_case_id="case-other", now_ms=now + 100)["hits"]), 0)
            ok_hits = mp.search(text="atomic CAS", current_case_id="case-allowed", now_ms=now + 100)["hits"]
            self.assertEqual(len(ok_hits), 1)
            self.assertEqual(ok_hits[0]["epistemic_notice"], EPISTEMIC_PRIOR_NOTICE)
            self.assertEqual(len(mp.search(text="atomic CAS", current_case_id="case-allowed", now_ms=now + 120_000)["hits"]), 0)

            store = DualLedgerStore.open_case(
                case_dir=Path(tmp) / "case-rep",
                case_id="case-rep",
                objective="Verify report deduplication and redaction",
                targets=[{"kind": "web_origin", "origin": "https://api.report.test"}],
            )
            save_auth_profile(
                store,
                "owner_prof",
                "https://api.report.test",
                headers={"X-Custom-Vault-Key": "FIXTURE_VAULT_VAL_998877"},
            )
            art = store.store_artifact(b"qa evidence", label="qa")
            for idx, path_suffix in ((1, "/api/invoices/10"), (2, "/api/invoices/20")):
                store.propose_finding(
                    Finding(
                        id=f"f-dup-{idx}",
                        title=f"Cross-tenant read on {path_suffix}",
                        finding_class=FindingClass.BROKEN_ACCESS_CONTROL.value,
                        severity_candidate="high",
                        target=f"https://api.report.test{path_suffix}",
                        summary="Observed with key FIXTURE_VAULT_VAL_998877 during QA run",
                        impact="Cross-tenant invoice visibility",
                        artifact_hashes=[art.hash],
                        verification={"kind": "http_replay", "method": "GET", "url": f"https://api.report.test{path_suffix}"},
                        status=FindingStatus.VERIFIED.value,
                    )
                )

            store.defer_direction(
                DeferredDirection(
                    id="def-1",
                    workstream="Legacy SOAP gateway",
                    reason="Waiting for QA fixtures",
                    affected_scope="https://api.report.test/soap",
                    created_at_ms=now,
                    updated_at_ms=now,
                )
            )
            merge_res = curate_and_merge_findings(store)
            self.assertEqual(merge_res["root_cause_groups"], 1)
            self.assertEqual(merge_res["merged_count"], 1)

            md_rep = export_report(store, fmt="md", include_candidates=True, redact=True)
            self.assertNotIn("FIXTURE_VAULT_VAL_998877", md_rep)
            self.assertIn("[REDACTED_SECRET]", md_rep)
            self.assertIn("### 被搁置方向", md_rep)
            self.assertIn("Legacy SOAP gateway", md_rep)

            sarif_doc = json.loads(export_report(store, fmt="sarif", include_candidates=True, redact=True))
            self.assertEqual(sarif_doc["version"], "2.1.0")
            self.assertEqual(len(sarif_doc["runs"][0]["results"]), 1)


if __name__ == "__main__":
    unittest.main()
