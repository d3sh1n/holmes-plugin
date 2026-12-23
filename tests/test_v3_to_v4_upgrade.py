"""Tests for strictly read-only lossless V3 -> V4 fork-upgrade (`upgrade_v3_to_v4`)."""

from __future__ import annotations

import hashlib
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from core.ledger import DualLedgerStore, detect_ledger_format, upgrade_v3_to_v4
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
)
from core.projections import MAX_MATERIALIZED_RECON_BYTES, ProjectionSqliteIndex

V3_CASEBOOK = Path(
    os.environ.get("HOLMES_V3_CASEBOOK")
    or (Path.home() / ".gemini" / "config" / "skills" / "holmes-pentest" / "scripts" / "casebook.py")
)
HOLMES_V4_BIN = Path(
    os.environ.get("HOLMES_V4_BIN")
    or (Path(__file__).resolve().parents[2] / "holmes-v4" / "target" / "release" / "holmes")
)


def _snapshot_tree_hashes(root: Path) -> dict[str, str]:
    out: dict[str, str] = {}
    for p in sorted(root.rglob("*")):
        if p.is_file():
            out[str(p.relative_to(root))] = hashlib.sha256(p.read_bytes()).hexdigest()
    return out


class TestV3ToV4Upgrade(unittest.TestCase):
    def test_lossless_readonly_v3_to_v4_upgrade_and_holmes_v4_verification(self) -> None:
        with tempfile.TemporaryDirectory(prefix="holmes-upgrade-") as tmp:
            src_v3 = Path(tmp) / "src-v3"
            dest_v4 = Path(tmp) / "dest-v4"

            # Create rich V3 Case (prefer real V3 casebook.py if present, else plugin V3 open)
            if V3_CASEBOOK.is_file():
                res_init = subprocess.run(
                    [
                        sys.executable,
                        "-B",
                        str(V3_CASEBOOK),
                        "init",
                        str(src_v3),
                        "--case-id",
                        "v3-upgrade-src",
                        "--target",
                        "https://shop.example.test",
                        "--engagement",
                        "private-authorized",
                        "--mode",
                        "black-box",
                    ],
                    capture_output=True,
                    text=True,
                    check=True,
                )
                self.assertEqual(res_init.returncode, 0)
                v3_store = DualLedgerStore.attach(src_v3)
            else:
                v3_store = DualLedgerStore.open_case(
                    case_dir=src_v3,
                    case_id="v3-upgrade-src",
                    objective="Assess checkout invariants",
                    targets=[{"kind": "web_origin", "origin": "https://shop.example.test"}],
                    ledger_format="v3",
                )

            v3_store.upsert_goal(
                Goal(
                    id="g-checkout",
                    title="Verify coupon single-use state invariant",
                    status=GoalStatus.IN_PROGRESS.value,
                    priority=150,
                )
            )
            v3_store.upsert_product_model(
                ProductModel(
                    id="pm-checkout",
                    target="https://shop.example.test",
                    version=1,
                    entries=[
                        ProductModelEntry(
                            id="ent-cart",
                            kind=ProductModelEntryKind.STATE_TRANSITION.value,
                            statement="Cart transitions: draft -> locked -> paid",
                        )
                    ],
                )
            )
            v3_store.upsert_hypothesis(
                Hypothesis(
                    id="h-coupon",
                    target="https://shop.example.test",
                    title="Duplicate coupon redemption race",
                    mechanism="Redeem handler checks balance outside transaction lock",
                    falsification_conditions=["Ledger debits coupon exactly once under concurrency"],
                    deep_required=True,
                )
            )
            v3_store.upsert_intent(
                Intent(
                    id="i-cart",
                    title="Map checkout API client",
                    description="Extract cart lock token header and redeem route",
                    kind=IntentKind.MODULE_MAP.value,
                )
            )
            art = v3_store.store_artifact(
                b'{"cart_id": 42, "lock_token": "tok_abc"}', label="cart-lock-sample"
            )
            v3_store.record_primitive(
                Primitive(
                    id="p-session",
                    kind="auth_session",
                    target="https://shop.example.test",
                    summary="Standard shopper cookie captured",
                    artifact_hashes=[art.hash],
                    verified=True,
                )
            )
            v3_store.upsert_gap(
                Gap(
                    id="gap-otp",
                    target="https://shop.example.test",
                    description="SMS MFA blocks payout route",
                    required_capability="mfa_session",
                )
            )
            assert v3_store.v3 is not None
            v3_store.v3.commit_raw_event(
                "exchange_registered",
                {
                    "id": "EX-0001",
                    "protocol": "HOLMES-EXCHANGE/v1",
                    "kind": "observation_signal",
                    "source_goal_id": "G-0001",
                    "target_goal_ids": ["G-0002"],
                    "summary": "Coupon endpoint accepts idempotency key in header",
                    "source_refs": ["G-0001"],
                    "material": None,
                    "created_at": "2026-12-22T00:00:00+00:00",
                },
            )

            # Snapshot EVERY file in src_v3 BEFORE upgrade
            before_hashes = _snapshot_tree_hashes(src_v3)

            # Run lossless read-only fork-upgrade
            summary = upgrade_v3_to_v4(src_v3, dest_v4)
            self.assertTrue(summary["ok"])
            self.assertGreaterEqual(summary["migrated_artifacts"], 1)

            # 1. Assert src_v3 directory is 100% untouched byte-for-byte!
            after_hashes = _snapshot_tree_hashes(src_v3)
            self.assertEqual(
                before_hashes,
                after_hashes,
                "upgrade_v3_to_v4 must NEVER modify any file in src_v3_dir",
            )

            # 2. Verify dest_v4 is valid Holmes V4 with provenance & projections
            self.assertEqual(detect_ledger_format(dest_v4), LedgerFormat.V4)
            v4_store = DualLedgerStore.attach(dest_v4)
            self.assertTrue(v4_store.verify_integrity()["ok"])
            st_v4 = v4_store.load_state()
            self.assertEqual(st_v4.case_id, "v3-upgrade-src")
            self.assertIn("https://shop.example.test", st_v4.targets)
            self.assertGreaterEqual(len(st_v4.goals), 2)
            self.assertGreaterEqual(len(st_v4.hypotheses), 1)
            self.assertGreaterEqual(len(st_v4.intents), 1)
            self.assertGreaterEqual(len(st_v4.primitives), 1)
            self.assertGreaterEqual(len(st_v4.deferred_directions), 1)
            self.assertIn("note-v3-upgrade-provenance", st_v4.notes)
            self.assertIn("[v3_seq=", st_v4.goals["G-0001"].title)

            recon_path = dest_v4 / "workspace" / "RECON_STATE.md"
            self.assertTrue(recon_path.is_file())
            self.assertLessEqual(recon_path.stat().st_size, MAX_MATERIALIZED_RECON_BYTES)

            idx = ProjectionSqliteIndex.for_case_dir(dest_v4)
            meta, counts = idx.read_meta_and_counts()
            self.assertIsNotNone(meta)
            self.assertGreaterEqual(counts["hypotheses"], 1)

            # 3. Verify real Rust `holmes-v4` binary accepts upgraded V4 Case!
            if HOLMES_V4_BIN.is_file():
                res_status = subprocess.run(
                    [str(HOLMES_V4_BIN), "status", str(dest_v4)],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(
                    res_status.returncode,
                    0,
                    f"holmes-v4 status failed on upgraded Case:\nstdout={res_status.stdout}\nstderr={res_status.stderr}",
                )


if __name__ == "__main__":
    unittest.main()
