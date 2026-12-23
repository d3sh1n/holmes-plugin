"""Golden compatibility tests between `holmes-plugin` and real `holmes-v4` Rust binary."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from core.ledger import DualLedgerStore, detect_ledger_format, pure_blake3_hex
from core.models import (
    CognitionNote,
    ExecutionRecord,
    ExecutionStatus,
    Finding,
    FindingClass,
    Gap,
    Goal,
    GoalStatus,
    Hypothesis,
    HypothesisStatus,
    Intent,
    IntentKind,
    IntentStatus,
    Invariant,
    LedgerFormat,
    NoteKind,
    Primitive,
    ProductModel,
    ProductModelEntry,
    ProductModelEntryKind,
    SeverityCandidate,
    TamperDetectedError,
    VersionedObjectRef,
    unix_millis,
)
from core.projections import (
    MAX_MATERIALIZED_RECON_BYTES,
    PROJECTION_SQLITE_SCHEMA_VERSION,
    ProjectionSqliteIndex,
)

HOLMES_V4_BIN = Path(
    os.environ.get("HOLMES_V4_BIN")
    or (Path(__file__).resolve().parents[2] / "holmes-v4" / "target" / "release" / "holmes")
)


def _official_blake3_input(length: int) -> bytes:
    """Official BLAKE3 test vector generator: bytes[i] = i % 251."""
    return bytes(i % 251 for i in range(length))


class TestV4CompatGolden(unittest.TestCase):
    def test_pure_stdlib_blake3_official_vectors(self) -> None:
        # Official BLAKE3 test vectors (BLAKE3-team/BLAKE3 test_vectors.json)
        vectors = {
            0: "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262",
            1: "2d3adedff11b61f14c886e35afa036736dcd87a74d27b5c1510225d0f592e213",
            63: "e9bc37a594daad83be9470df7f7b3798297c3d834ce80ba85d6e207627b7db7b",
            64: "4eed7141ea4a5cd4b788606bd23f46e212af9cacebacdc7d1f4c6dc7f2511b98",
            65: "de1e5fa0be70df6d2be8fffd0e99ceaa8eb6e8c93a63f2d8d1c30ecb6b263dee",
            1024: "42214739f095a406f3fc83deb889744ac00df831c10daa55189b5d121c855af7",
            1025: "d00278ae47eb27b34faecf67b4fe263f82d5412916c1ffd97c8cb7fb814b8444",
            2048: "e776b6028c7cd22a4d0ba182a8bf62205d2ef576467e838ed6f2529b85fba24a",
            8193: "bab6c09cb8ce8cf459261398d2e7aef35700bf488116ceb94a36d0f5f1b7bc3b",
        }
        for n, expected in vectors.items():
            got = pure_blake3_hex(_official_blake3_input(n))
            self.assertEqual(got, expected, f"BLAKE3 mismatch for length {n}")

    @unittest.skipUnless(HOLMES_V4_BIN.is_file(), "holmes-v4 release binary not built")
    def test_multichunk_blake3_ledger_entry_matches_rust_holmes_v4(self) -> None:
        with tempfile.TemporaryDirectory(prefix="holmes-v4-multichunk-") as tmp:
            case_dir = Path(tmp) / "case-multichunk"
            store = DualLedgerStore.open_case(
                case_dir=case_dir,
                case_id="case-multichunk",
                objective="Verify >9KB multi-chunk BLAKE3 LedgerEntry against Rust blake3",
                targets=[{"kind": "web_origin", "origin": "https://b3.example.test"}],
                ledger_format="v4",
            )
            assert store.v4 is not None
            for n in (0, 1, 63, 64, 65, 1024, 1025, 2048, 8193):
                store.store_artifact(_official_blake3_input(n), label=f"vec-{n}")
            big_notes = [
                CognitionNote(
                    id=f"n-{k}",
                    kind=NoteKind.MODELING.value,
                    content=("M" * 1000) + f"-chunk-{k}",
                ).to_dict()
                for k in range(9)
            ]
            store.v4.append_event({"type": "cognition_notes_batch_recorded", "notes": big_notes})
            res_status = subprocess.run(
                [str(HOLMES_V4_BIN), "status", str(case_dir)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(
                res_status.returncode,
                0,
                f"Rust holmes-v4 rejected >9KB multi-chunk BLAKE3 entry:\n{res_status.stderr}",
            )

    @unittest.skipUnless(HOLMES_V4_BIN.is_file(), "holmes-v4 release binary not built")
    def test_holmes_v4_open_plugin_append_holmes_v4_verify_roundtrip(self) -> None:
        with tempfile.TemporaryDirectory(prefix="holmes-v4-golden-") as tmp:
            case_dir = Path(tmp) / "case-v4-roundtrip"
            # 1. Open Case using real Rust `holmes-v4` binary
            res_open = subprocess.run(
                [
                    str(HOLMES_V4_BIN),
                    "open",
                    str(case_dir),
                    "case-v4-roundtrip",
                    "Verify multi-tenant authorization boundaries",
                    "--origin",
                    "https://portal.example.test",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(
                res_open.returncode,
                0,
                f"holmes open failed: stdout={res_open.stdout} stderr={res_open.stderr}",
            )

            # 2. Attach via holmes-plugin DualLedgerStore
            self.assertEqual(detect_ledger_format(case_dir), LedgerFormat.V4)
            store = DualLedgerStore.attach(case_dir)
            state0 = store.load_state()
            self.assertEqual(state0.case_id, "case-v4-roundtrip")
            self.assertIn("https://portal.example.test", state0.targets)
            self.assertTrue(store.verify_integrity()["ok"])

            # 3. Store artifact + append cognitive/planning/finding events from plugin
            art = store.store_artifact(
                b'{"order_id": 1001, "owner": "alice", "role": "user"}',
                media_type="application/json",
                label="owner-baseline-order.json",
            )
            self.assertTrue((case_dir / "artifacts" / art.hash).is_file())

            store.upsert_goal(
                Goal(
                    id="goal-authz",
                    title="Audit cross-tenant order access",
                    target="https://portal.example.test",
                    status=GoalStatus.IN_PROGRESS.value,
                    priority=150,
                    created_by_role="lead",
                )
            )
            store.upsert_product_model(
                ProductModel(
                    id="pm-orders",
                    target="https://portal.example.test",
                    version=1,
                    entries=[
                        ProductModelEntry(
                            id="ent-order",
                            kind=ProductModelEntryKind.ENTITY.value,
                            statement="Order resource keyed by numeric order_id",
                            artifact_hashes=[art.hash],
                        )
                    ],
                )
            )
            store.upsert_invariant(
                Invariant(
                    id="inv-order-owner",
                    target="https://portal.example.test",
                    version=1,
                    product_model_ref=VersionedObjectRef("pm-orders", 1),
                    statement="Only the order owner may read or modify /api/orders/{id}",
                    artifact_hashes=[art.hash],
                )
            )
            store.upsert_hypothesis(
                Hypothesis(
                    id="hyp-idor",
                    target="https://portal.example.test",
                    title="Missing ownership check on GET /api/orders/{id}",
                    mechanism="Order lookup queries by primary key without tenant predicate",
                    status=HypothesisStatus.OPEN.value,
                    product_model_ref=VersionedObjectRef("pm-orders", 1),
                    invariant_ref=VersionedObjectRef("inv-order-owner", 1),
                    deep_required=True,
                )
            )
            # Advance ProductModel to v2 -> triggers automatic StaleReference detection
            store.upsert_product_model(
                ProductModel(
                    id="pm-orders",
                    target="https://portal.example.test",
                    version=2,
                    entries=[
                        ProductModelEntry(
                            id="ent-order",
                            kind=ProductModelEntryKind.ENTITY.value,
                            statement="Order resource requires both order_id and X-Tenant-Id header",
                            artifact_hashes=[art.hash],
                        )
                    ],
                )
            )
            store.upsert_intent(
                Intent(
                    id="int-order-diff",
                    title="Run symmetric cross-role order differential",
                    description="Compare owner 2xx baseline against attacker session with identical headers",
                    kind=IntentKind.DEEP_DIVE.value,
                    target="https://portal.example.test",
                    priority=145,
                    status=IntentStatus.PARKED.value,
                    required_capabilities=["auth_session"],
                    goal_id="goal-authz",
                    hypothesis_id="hyp-idor",
                )
            )
            store.upsert_gap(
                Gap(
                    id="gap-session",
                    target="https://portal.example.test",
                    description="Need secondary authenticated session for cross-role diff",
                    required_capability="auth_session",
                )
            )
            # Verified auth_session primitive should auto-bridge gap and wake parked intent
            store.record_primitive(
                Primitive(
                    id="prim-auth",
                    kind="auth_session",
                    target="https://portal.example.test",
                    summary="Acquired valid secondary user bearer session",
                    artifact_hashes=[art.hash],
                    verified=True,
                )
            )
            store.record_execution(
                ExecutionRecord(
                    id="exec-1",
                    actor="worker",
                    actor_id="worker-1",
                    tool="http_request",
                    target="https://portal.example.test",
                    args_preview="GET /api/orders/1001",
                    status=ExecutionStatus.SUCCEEDED.value,
                    artifact_hashes=[art.hash],
                    started_at_ms=unix_millis(),
                )
            )
            store.record_note(
                CognitionNote(
                    id="note-contract-1",
                    kind=NoteKind.MODELING.value,
                    target="https://portal.example.test",
                    content="Portal API requires X-Tenant-Id header alongside Bearer token.",
                    artifact_hashes=[art.hash],
                )
            )

            # Verify plugin projections, stale refs, auto-wake, RECON_STATE.md, and SQLite rebuild
            state_final = store.load_state()
            stale = state_final.compute_stale_references()
            self.assertGreaterEqual(len(stale), 2)
            self.assertEqual(state_final.gaps["gap-session"].status, "bridged")
            self.assertEqual(state_final.intents["int-order-diff"].status, IntentStatus.OPEN.value)

            proj = store.sync_projections()
            self.assertLessEqual(proj["recon_state_bytes"], MAX_MATERIALIZED_RECON_BYTES)

            # Delete SQLite index and verify 100% deterministic reconstruction
            idx = ProjectionSqliteIndex.for_case_dir(case_dir)
            meta1, counts1 = idx.read_meta_and_counts()
            self.assertIsNotNone(meta1)
            self.assertEqual(meta1[3], PROJECTION_SQLITE_SCHEMA_VERSION)
            idx.db_path.unlink()
            for suffix in ("-wal", "-shm"):
                p_side = Path(f"{idx.db_path}{suffix}")
                if p_side.exists():
                    p_side.unlink()
            store.sync_projections()
            meta2, counts2 = idx.read_meta_and_counts()
            self.assertEqual(meta1, meta2)
            self.assertEqual(counts1, counts2)

            # 4. Verify real Rust `holmes-v4` accepts EVERY plugin-written event & artifact
            res_status = subprocess.run(
                [str(HOLMES_V4_BIN), "status", str(case_dir)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(
                res_status.returncode,
                0,
                f"holmes status rejected plugin ledger:\nstdout={res_status.stdout}\nstderr={res_status.stderr}",
            )
            res_report = subprocess.run(
                [str(HOLMES_V4_BIN), "report", str(case_dir), "json"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(
                res_report.returncode,
                0,
                f"holmes report json failed:\nstdout={res_report.stdout}\nstderr={res_report.stderr}",
            )
            report_json = json.loads(res_report.stdout)
            self.assertEqual(report_json.get("case_id"), "case-v4-roundtrip")

    @unittest.skipUnless(HOLMES_V4_BIN.is_file(), "holmes-v4 release binary not built")
    def test_plugin_opened_v4_case_verified_by_holmes_v4_and_tamper_detection(self) -> None:
        with tempfile.TemporaryDirectory(prefix="holmes-v4-plugin-open-") as tmp:
            case_dir = Path(tmp) / "case-from-plugin"
            store = DualLedgerStore.open_case(
                case_dir=case_dir,
                case_id="case-from-plugin",
                objective="Test V4 creation directly from holmes-plugin",
                targets=[{"kind": "web_origin", "origin": "https://api.example.test"}],
                ledger_format="v4",
            )
            art = store.store_artifact(b"HTTP/1.1 200 OK\r\n\r\n{\"ok\":true}", label="probe-resp")
            store.propose_finding(
                Finding(
                    id="f-sample-1",
                    title="Sample candidate finding",
                    finding_class=FindingClass.BROKEN_ACCESS_CONTROL.value,
                    severity_candidate=SeverityCandidate.HIGH.value,
                    target="https://api.example.test/v1/orders/1001",
                    summary="Cross-tenant order object returned to unauthorized role",
                    impact="Unauthorized read of sibling tenant order records",
                    artifact_hashes=[art.hash],
                    verification={
                        "kind": "http_replay",
                        "method": "GET",
                        "url": "https://api.example.test/v1/orders/1001",
                        "expect_status": 200,
                    },
                    proposed_by="host-worker",
                )
            )
            res_status = subprocess.run(
                [str(HOLMES_V4_BIN), "status", str(case_dir)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(
                res_status.returncode,
                0,
                f"holmes status failed on plugin-opened V4 case: {res_status.stderr}",
            )

            # Tamper a single byte in events.jsonl -> must fail closed!
            ledger = case_dir / "events.jsonl"
            raw = ledger.read_text(encoding="utf-8")
            ledger.write_text(raw.replace("Sample candidate finding", "Tampered finding title!"), encoding="utf-8")
            with self.assertRaises(TamperDetectedError):
                store.verify_integrity()


if __name__ == "__main__":
    unittest.main()
