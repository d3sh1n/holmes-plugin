"""Golden compatibility tests between `holmes-plugin` and real Holmes V3 `casebook.py`."""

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

from core.ledger import DualLedgerStore, detect_ledger_format
from core.models import (
    Gap,
    Goal,
    GoalStatus,
    Hypothesis,
    Intent,
    IntentKind,
    LedgerFormat,
    Primitive,
    ProductModel,
    ProductModelEntry,
    ProductModelEntryKind,
    TamperDetectedError,
)

V3_CASEBOOK = Path(
    os.environ.get("HOLMES_V3_CASEBOOK")
    or (Path.home() / ".gemini" / "config" / "skills" / "holmes-pentest" / "scripts" / "casebook.py")
)


class TestV3CompatGolden(unittest.TestCase):
    @unittest.skipUnless(V3_CASEBOOK.is_file(), "holmes-pentest V3 casebook.py not installed")
    def test_v3_init_plugin_append_and_v3_casebook_verify_roundtrip(self) -> None:
        with tempfile.TemporaryDirectory(prefix="holmes-v3-golden-") as tmp:
            case_dir = Path(tmp) / "v3-roundtrip"
            # 1. Initialize real Holmes V3 Case using casebook.py
            res_init = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(V3_CASEBOOK),
                    "init",
                    str(case_dir),
                    "--case-id",
                    "v3-roundtrip",
                    "--target",
                    "https://app.example.test",
                    "--engagement",
                    "private-authorized",
                    "--mode",
                    "black-box",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(
                res_init.returncode,
                0,
                f"V3 casebook init failed: stdout={res_init.stdout} stderr={res_init.stderr}",
            )

            # 2. Attach via holmes-plugin -> auto-detect V3 & fold unified CaseState
            self.assertEqual(detect_ledger_format(case_dir), LedgerFormat.V3)
            store = DualLedgerStore.attach(case_dir)
            st0 = store.load_state()
            self.assertEqual(st0.case_id, "v3-roundtrip")
            self.assertEqual(st0.ledger_format, LedgerFormat.V3)
            self.assertGreaterEqual(len(st0.goals), 1)
            self.assertTrue(store.verify_integrity()["ok"])

            # 3. Append in-place native V3 events via DualLedgerStore (including alpha.3 exchange_registered)
            store.upsert_goal(
                Goal(
                    id="goal-v3-extra",
                    title="Verify account billing workflow invariants",
                    status=GoalStatus.IN_PROGRESS.value,
                    priority=140,
                )
            )
            store.upsert_product_model(
                ProductModel(
                    id="pm-billing",
                    target="https://app.example.test",
                    version=1,
                    entries=[
                        ProductModelEntry(
                            id="ent-invoice",
                            kind=ProductModelEntryKind.ENTITY.value,
                            statement="Invoice objects belong to a single organization tenant",
                        )
                    ],
                )
            )
            store.upsert_hypothesis(
                Hypothesis(
                    id="hyp-invoice",
                    target="https://app.example.test",
                    title="Cross-tenant invoice export",
                    mechanism="Export endpoint omits organization ownership check",
                    falsification_conditions=["Attacker session receives 403 with valid CSRF token"],
                )
            )
            store.upsert_intent(
                Intent(
                    id="int-invoice",
                    title="Inspect invoice export JS contract",
                    description="Trace frontend export handler and parameters",
                    kind=IntentKind.EXPLORE.value,
                )
            )
            art = store.store_artifact(b"invoice export contract snapshot", label="invoice-js")
            store.record_primitive(
                Primitive(
                    id="prim-sess",
                    kind="auth_session",
                    target="https://app.example.test",
                    summary="Valid standard user session acquired",
                    artifact_hashes=[art.hash],
                    verified=True,
                )
            )
            store.upsert_gap(
                Gap(
                    id="gap-admin",
                    target="https://app.example.test",
                    description="Admin approval endpoint unreachable without staff role",
                    required_capability="admin_privilege",
                )
            )
            # Also exercise 3.0-alpha.3 `exchange_registered` event compatibility
            assert store.v3 is not None
            store.v3.commit_raw_event(
                "exchange_registered",
                {
                    "id": "EX-0001",
                    "protocol": "HOLMES-EXCHANGE/v1",
                    "kind": "observation_signal",
                    "source_goal_id": "G-0001",
                    "target_goal_ids": ["G-0002"],
                    "summary": "Shared JWT tenant claim observed on billing gateway",
                    "source_refs": ["G-0001"],
                    "material": None,
                    "created_at": "2026-12-22T00:00:00+00:00",
                },
            )

            # Verify folded unified CaseState reflects all V3 mutations cleanly
            st1 = store.load_state()
            self.assertGreaterEqual(len(st1.goals), 2)
            self.assertGreaterEqual(len(st1.hypotheses), 1)
            self.assertGreaterEqual(len(st1.intents), 1)
            self.assertGreaterEqual(len(st1.primitives), 1)
            self.assertIn("EX-0001", st1.anomaly_leads)
            self.assertGreaterEqual(len(st1.deferred_directions), 1)

            # 4. Run real V3 `casebook.py verify` -> MUST pass 100%!
            res_verify = subprocess.run(
                [sys.executable, "-B", str(V3_CASEBOOK), "verify", str(case_dir)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(
                res_verify.returncode,
                0,
                f"V3 casebook verify failed after plugin writes:\nstdout={res_verify.stdout}\nstderr={res_verify.stderr}",
            )
            payload = json.loads(res_verify.stdout)
            self.assertTrue(payload.get("ok"))
            self.assertEqual(payload.get("artifact_integrity"), "verified")

            # 5. Torn-tail crash recovery test (append partial unterminated JSON without '\n')
            events_file = case_dir / "events.jsonl"
            pre_count = store.load_state().revision
            with events_file.open("ab") as fh:
                fh.write(b'{"seq":999,"type":"truncated_crash_line')
            recovered_store = DualLedgerStore.attach(case_dir)
            self.assertEqual(recovered_store.load_state().revision, pre_count)
            res_verify2 = subprocess.run(
                [sys.executable, "-B", str(V3_CASEBOOK), "verify", str(case_dir)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res_verify2.returncode, 0, res_verify2.stderr)

            # 6. Complete newline-terminated tampered line MUST fail closed (not treated as crash)
            with events_file.open("ab") as fh:
                fh.write(b'{"seq":999,"type":"lead_added","timestamp":"2026-01-01","payload":{},"prev_hash":"0","event_hash":"bad"}\n')
            with self.assertRaises(TamperDetectedError):
                recovered_store.verify_integrity()


if __name__ == "__main__":
    unittest.main()
