"""End-to-end loopback QA tests for Holmes P3 harness, verification gates, MCP server, and CLI.

Runs a local standard-library `ThreadingHTTPServer` on `127.0.0.1:0` covering:
1. FN1: Header-symmetry cloning (`X-CSRF-Token` + `X-Tenant-Version` preserved across profiles)
2. FN2: HTTP 200 JSON envelope calibration + homomorphic sentinel negative-control Gate B
3. FN4: Accepted HTTP 200 echo vs persistent state readback (`readback_arm` & `http_sequence`)
4. MCP `stdio` JSON-RPC 2.0 server (`< 4 KB` schema, version lock, `RESUME_REQUIRED`), CLI 1:1 parity,
   and real Rust `holmes-v4` + V3 `casebook.py` golden integrity verification.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from core.gates import (
    build_blind_bundle,
    propose_finding_with_preflight,
    record_finding_verification,
    run_tier1_verification,
)
from core.harness.holmes_harness import (
    batch_probe,
    calibrate_baseline,
    differential_run,
    execute_http_sequence,
    ingest_exchange,
    save_auth_profile,
)
from core.ledger.router import DualLedgerStore
from core.mcp_server import INSTALL_ROOT, PLUGIN_VERSION, TOOLS_SCHEMA
from core.models import Finding, FindingClaimKind, FindingClass, FindingStatus, KernelError

RUST_HOLMES_BIN = Path(
    os.environ.get("HOLMES_V4_BIN")
    or (Path(__file__).resolve().parents[2] / "holmes-v4" / "target" / "release" / "holmes")
)
V3_CASEBOOK_CLI = Path(
    os.environ.get("HOLMES_V3_CASEBOOK")
    or (Path.home() / ".gemini" / "config" / "skills" / "holmes-pentest" / "scripts" / "casebook.py")
)
MCP_SERVER_SCRIPT = Path(__file__).resolve().parents[1] / "core" / "mcp_server.py"
CLI_SCRIPT = Path(__file__).resolve().parents[1] / "core" / "cli.py"


class _LocalQaApiHandler(BaseHTTPRequestHandler):
    """Deterministic local mock HTTP API for P3 regression tests."""

    def log_message(self, format: str, *args: Any) -> None:
        return

    def _send_json(self, status: int, body: Dict[str, Any], extra_headers: Dict[str, str] | None = None) -> None:
        raw = json.dumps(body, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        for k, v in (extra_headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self) -> None:
        path = self.path.split("?", 1)[0]
        auth = self.headers.get("Authorization", "")
        csrf = self.headers.get("X-CSRF-Token", "")
        tenant_ver = self.headers.get("X-Tenant-Version", "")

        # FN1: requires non-auth headers; returns order data for both tenant_a and tenant_b
        if path == "/api/orders/101":
            if csrf != "csrf-sym-ok" or tenant_ver != "2026-01":
                self._send_json(403, {"ok": False, "code": "CSRF_OR_VER_MISSING"})
                return
            if auth in {"Bearer tok-tenant-a", "Bearer tok-tenant-b"}:
                self._send_json(
                    200,
                    {"ok": True, "code": "OK_0", "order_id": 101, "owner": "tenant_a", "amount": 500},
                )
                return
            self._send_json(401, {"ok": False, "code": "AUTH_REQUIRED"})
            return

        if path.startswith("/api/orders/"):
            # Nonexistent sentinel ID returns 404
            self._send_json(404, {"ok": False, "code": "NOT_FOUND"})
            return

        # FN2a: HTTP 200 envelope with JSON business denial code
        if path == "/api/rpc/account":
            if auth == "Bearer tok-tenant-a":
                self._send_json(200, {"ok": True, "code": "OK_0", "account": "tenant_a", "plan": "enterprise"})
            else:
                self._send_json(200, {"ok": False, "code": "DENIED_403", "msg": "access denied"})
            return

        # FN2b: Public catch-all route returning identical 200 JSON for any sentinel ID
        if path.startswith("/api/public/catalog/"):
            self._send_json(200, {"ok": True, "code": "OK_0", "catalog": "public", "banner": "welcome-all"})
            return

        # FN4 readback endpoint: constant persistent balance = 100
        if path == "/api/ledger/balance":
            self._send_json(200, {"ok": True, "code": "OK_0", "balance": 100})
            return

        # Standard 404 for canary and unknown paths
        self._send_json(404, {"ok": False, "code": "ROUTE_NOT_FOUND"})

    def do_POST(self) -> None:
        path = self.path.split("?", 1)[0]
        length = int(self.headers.get("Content-Length", "0") or 0)
        if length > 0:
            self.rfile.read(length)

        # FN4: returns HTTP 200 accepted echo without mutating persistent ledger balance
        if path == "/api/ledger/apply-credit":
            self._send_json(200, {"ok": True, "code": "OK_0", "accepted": True, "note": "idempotent-noop"})
            return

        self._send_json(404, {"ok": False, "code": "ROUTE_NOT_FOUND"})


def _start_local_server() -> Tuple[ThreadingHTTPServer, str]:
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _LocalQaApiHandler)
    port = srv.server_address[1]
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    return srv, f"http://127.0.0.1:{port}"


class TestSyntheticLoopbackE2E(unittest.TestCase):
    def setUp(self) -> None:
        self.server, self.origin = _start_local_server()

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()

    def test_fn1_fn2_fn4_harness_and_truth_gate_2_loopback(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            case_dir = Path(tmp) / "loopback-v4"
            store = DualLedgerStore.open_case(
                case_dir=case_dir,
                case_id="case-loopback-e2e",
                objective="Verify FN1 header cloning, FN2 envelope & sentinel, FN4 readback",
                targets=[{"kind": "web_origin", "origin": self.origin}],
            )

            # Save two tenant profiles into 0600 Vault (zero plaintext in events.jsonl)
            auth_a = save_auth_profile(
                store,
                "tenant_a",
                self.origin,
                headers={"Authorization": "Bearer tok-tenant-a"},
                role="tenant_a",
            )
            save_auth_profile(
                store,
                "tenant_b",
                self.origin,
                headers={"Authorization": "Bearer tok-tenant-b"},
                role="tenant_b",
            )
            self.assertTrue(auth_a["ok"])
            ledger_text = (case_dir / "events.jsonl").read_text(encoding="utf-8")
            self.assertNotIn("tok-tenant-a", ledger_text)
            self.assertNotIn("tok-tenant-b", ledger_text)

            # FN2a: Calibrate baseline & HTTP 200 JSON business_denied envelope
            cal = calibrate_baseline(
                store,
                self.origin,
                auth_profile="tenant_a",
                denied_probe_path="/api/rpc/account",
                owner_probe_path="/api/rpc/account",
                code_pointer="/code",
            )
            self.assertTrue(cal["ok"])
            self.assertEqual(cal["denied_code"], "DENIED_403")
            self.assertEqual(cal["success_code"], "OK_0")

            # Batch probe checks concurrent execution + envelope classification
            bp = batch_probe(
                store,
                [
                    {"method": "GET", "url": f"{self.origin}/api/rpc/account", "auth_profile": "tenant_a"},
                    {"method": "GET", "url": f"{self.origin}/api/rpc/account"},
                    {"method": "GET", "url": f"{self.origin}/api/public/catalog/101"},
                ],
                max_workers=3,
            )
            self.assertEqual(bp["count"], 3)
            verdicts = {r["url"] + ":" + str(r["business_code"]): r["envelope_verdict"] for r in bp["results"]}
            self.assertEqual(verdicts[f"{self.origin}/api/rpc/account:DENIED_403"], "business_denied")
            self.assertEqual(verdicts[f"{self.origin}/api/rpc/account:OK_0"], "business_success")

            # FN1: Symmetric header cloning (`X-CSRF-Token` + `X-Tenant-Version` preserved for tenant_b!)
            diff_fn1 = differential_run(
                store,
                baseline_arm={
                    "method": "GET",
                    "url": f"{self.origin}/api/orders/101",
                    "auth_profile": "tenant_a",
                    "headers": {"X-CSRF-Token": "csrf-sym-ok", "X-Tenant-Version": "2026-01"},
                },
                perturbation={"kind": "cross_role", "auth_profile": "tenant_b"},
            )
            self.assertTrue(diff_fn1["header_symmetry_preserved"])
            self.assertEqual(diff_fn1["baseline"]["status"], 200)
            self.assertEqual(diff_fn1["perturbed"]["status"], 200)
            self.assertTrue(diff_fn1["perturbed"]["business_success"])

            # Verify FN1 finding passes Tier-1 (Gate A + Gate B sentinel 99999991 returns 404!)
            f_fn1 = Finding(
                id="finding-fn1",
                title="Cross-tenant order read on /api/orders/101",
                finding_class=FindingClass.BROKEN_ACCESS_CONTROL.value,
                severity_candidate="high",
                claim_kind=FindingClaimKind.READ.value,
                claim="tenant_b can read tenant_a order 101 when symmetric headers are present",
                target=f"{self.origin}/api/orders/101",
                summary="Symmetric cross-role probe returned order 101 data",
                impact="Cross-tenant data exposure",
                artifact_hashes=[diff_fn1["perturbed"]["artifact_hash"]],
                verification={
                    "kind": "http_replay",
                    "method": "GET",
                    "url": f"{self.origin}/api/orders/101",
                    "headers": {
                        "Authorization": "Bearer tok-tenant-b",
                        "X-CSRF-Token": "csrf-sym-ok",
                        "X-Tenant-Version": "2026-01",
                    },
                    "expect_status": 200,
                    "expect_body_contains": '"owner": "tenant_a"',
                    "object_id_location": "path:-1",
                },
            )
            prop1 = propose_finding_with_preflight(store, f_fn1, run_hot_preflight=True)
            self.assertTrue(prop1["preflight_diagnostic"]["passed"])
            ver1 = record_finding_verification(
                store, "finding-fn1", outcome="verified", summary="Verified via Tier-1 + sentinel control"
            )
            self.assertEqual(ver1["finding_status"], FindingStatus.VERIFIED.value)

            # FN2b: Public catch-all catalog route MUST FAIL Gate B homomorphic sentinel check!
            f_fn2_fp = Finding(
                id="finding-fn2-fp",
                title="False positive on public catalog",
                finding_class=FindingClass.BROKEN_ACCESS_CONTROL.value,
                severity_candidate="medium",
                claim_kind=FindingClaimKind.READ.value,
                claim="Claims catalog 101 is private",
                target=f"{self.origin}/api/public/catalog/101",
                summary="Returned 200 on catalog 101",
                impact="None (false positive test)",
                artifact_hashes=[bp["artifact_hashes"][-1]],
                verification={
                    "kind": "http_replay",
                    "method": "GET",
                    "url": f"{self.origin}/api/public/catalog/101",
                    "expect_status": 200,
                    "expect_body_contains": "welcome-all",
                    "object_id_location": "path:-1",
                },
            )
            propose_finding_with_preflight(store, f_fn2_fp, run_hot_preflight=False)
            bundle_fp = build_blind_bundle(store, "finding-fn2-fp", run_tier1=True)
            self.assertFalse(bundle_fp["tier1_passed"])
            self.assertIn("Gate B failed", bundle_fp["tier1_summary"])
            with self.assertRaises(KernelError):
                record_finding_verification(
                    store, "finding-fn2-fp", outcome="verified", summary="Should be blocked by Gate B"
                )

            # FN4: Accepted 200 echo vs persistent state readback (`persistent_state_mutated == False`)
            diff_fn4 = differential_run(
                store,
                baseline_arm={
                    "method": "POST",
                    "url": f"{self.origin}/api/ledger/apply-credit",
                    "auth_profile": "tenant_a",
                    "headers": {"Content-Type": "application/json"},
                    "body": {"voucher": "V-01"},
                },
                perturbation={"kind": "state_order", "auth_profile": "tenant_b"},
                readback_arm={"method": "GET", "url": f"{self.origin}/api/ledger/balance", "auth_profile": "tenant_a"},
            )
            self.assertEqual(diff_fn4["perturbed"]["status"], 200)
            self.assertTrue(diff_fn4["readback"]["checked"])
            self.assertFalse(diff_fn4["readback"]["persistent_state_mutated"])

            # HttpSequence `expect_json_pointer_ne_var` also rejects unchanged persistent balance!
            seq_fn4 = execute_http_sequence(
                store,
                [
                    {
                        "step_id": "before",
                        "method": "GET",
                        "url": f"{self.origin}/api/ledger/balance",
                        "auth_profile": "tenant_a",
                        "expect_status": 200,
                        "extract_json_pointers": {"before_bal": "/balance"},
                    },
                    {
                        "step_id": "apply",
                        "method": "POST",
                        "url": f"{self.origin}/api/ledger/apply-credit",
                        "auth_profile": "tenant_b",
                        "expect_status": 200,
                    },
                    {
                        "step_id": "after",
                        "method": "GET",
                        "url": f"{self.origin}/api/ledger/balance",
                        "auth_profile": "tenant_a",
                        "expect_status": 200,
                        "expect_json_pointer_ne_var": {"/balance": "before_bal"},
                    },
                ],
                max_steps=4,
            )
            self.assertFalse(seq_fn4["passed"])
            self.assertIn("persistent state unchanged", seq_fn4["summary"])

            # Test ingest_exchange bridging external capture into ledger + vault
            ing = ingest_exchange(
                store,
                request_data={
                    "method": "GET",
                    "url": f"{self.origin}/api/rpc/account",
                    "headers": {"Authorization": "Bearer tok-from-browser"},
                },
                response_data={"status": 200, "headers": {}, "body": {"ok": True, "code": "OK_0"}},
                save_as_auth_profile="browser_prof",
            )
            self.assertTrue(ing["ok"])
            self.assertIsNotNone(ing["auth_profile_saved"])

            # Golden verification against REAL Rust holmes-v4 binary!
            if RUST_HOLMES_BIN.is_file():
                p_stat = subprocess.run(
                    [str(RUST_HOLMES_BIN), "status", str(case_dir)],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(
                    p_stat.returncode, 0, f"Rust holmes status failed:\n{p_stat.stderr}\n{p_stat.stdout}"
                )
                p_rep = subprocess.run(
                    [str(RUST_HOLMES_BIN), "report", str(case_dir), "--format", "json"],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(
                    p_rep.returncode, 0, f"Rust holmes report json failed:\n{p_rep.stderr}\n{p_rep.stdout}"
                )

    def test_mcp_stdio_server_cli_parity_version_lock_and_resume_required(self) -> None:
        # 1. Verify total 6-tool JSON Schema stays compact (< 4,096 bytes)
        schema_bytes = len(json.dumps(TOOLS_SCHEMA, ensure_ascii=False, separators=(",", ":")).encode("utf-8"))
        self.assertEqual(len(TOOLS_SCHEMA), 6)
        self.assertLess(schema_bytes, 4096, f"MCP tools schema exceeded 4 KB: {schema_bytes} bytes")

        with tempfile.TemporaryDirectory() as tmp:
            case_dir = Path(tmp) / "mcp-case-v4"
            # 2. Spawn real `core/mcp_server.py` over stdio pipes (NDJSON framing)
            proc = subprocess.Popen(
                [sys.executable, "-B", str(MCP_SERVER_SCRIPT)],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            assert proc.stdin is not None and proc.stdout is not None

            def rpc(msg: Dict[str, Any]) -> Dict[str, Any]:
                proc.stdin.write((json.dumps(msg) + "\n").encode("utf-8"))
                proc.stdin.flush()
                line = proc.stdout.readline()
                return json.loads(line.decode("utf-8"))

            try:
                init_r = rpc({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
                self.assertEqual(init_r["result"]["serverInfo"]["version"], PLUGIN_VERSION)

                list_r = rpc({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
                tool_names = [t["name"] for t in list_r["result"]["tools"]]
                self.assertEqual(
                    tool_names,
                    [
                        "holmes_case",
                        "holmes_plan",
                        "holmes_cognition",
                        "holmes_experiment",
                        "holmes_settle",
                        "holmes_finding",
                    ],
                )

                # Open case via MCP
                open_r = rpc(
                    {
                        "jsonrpc": "2.0",
                        "id": 3,
                        "method": "tools/call",
                        "params": {
                            "name": "holmes_case",
                            "arguments": {
                                "action": "open",
                                "case_dir": str(case_dir),
                                "payload": {
                                    "case_id": "mcp-e2e",
                                    "objective": "Verify MCP stdio 6 facades",
                                    "targets": [{"kind": "web_origin", "origin": self.origin}],
                                },
                            },
                        },
                    }
                )
                open_body = json.loads(open_r["result"]["content"][0]["text"])
                self.assertTrue(open_body["ok"])
                rev1 = open_body["anchor"]["revision"]

                # Single-tree version lock mismatch check
                lock_r = rpc(
                    {
                        "jsonrpc": "2.0",
                        "id": 4,
                        "method": "tools/call",
                        "params": {
                            "name": "holmes_case",
                            "arguments": {
                                "action": "anchor",
                                "case_dir": str(case_dir),
                                "payload": {"expected_install_root": "/tmp/wrong-install-tree"},
                            },
                        },
                    }
                )
                lock_body = json.loads(lock_r["result"]["content"][0]["text"])
                self.assertFalse(lock_body["ok"])
                self.assertEqual(lock_body["error_code"], "VERSION_LOCK_MISMATCH")

                # Upsert intent via MCP
                up_r = rpc(
                    {
                        "jsonrpc": "2.0",
                        "id": 5,
                        "method": "tools/call",
                        "params": {
                            "name": "holmes_plan",
                            "arguments": {
                                "action": "upsert_intent",
                                "case_dir": str(case_dir),
                                "known_revision": rev1,
                                "payload": {
                                    "id": "int-mcp-1",
                                    "title": "Map order routes",
                                    "description": "Map orders route",
                                    "kind": "module_map",
                                    "target": f"{self.origin}/api/orders/101",
                                },
                            },
                        },
                    }
                )
                up_body = json.loads(up_r["result"]["content"][0]["text"])
                self.assertTrue(up_body["ok"])

                # Stale `known_revision` triggers `RESUME_REQUIRED` compaction fence!
                stale_r = rpc(
                    {
                        "jsonrpc": "2.0",
                        "id": 6,
                        "method": "tools/call",
                        "params": {
                            "name": "holmes_plan",
                            "arguments": {
                                "action": "claim",
                                "case_dir": str(case_dir),
                                "known_revision": rev1,
                                "payload": {"worker_id": "mcp-w1"},
                            },
                        },
                    }
                )
                stale_body = json.loads(stale_r["result"]["content"][0]["text"])
                self.assertFalse(stale_body["ok"])
                self.assertEqual(stale_body["error_code"], "RESUME_REQUIRED")
                self.assertIn("anchor", stale_body)

                # Claim with fresh revision returns JIT micro-lens + attempt_id
                claim_r = rpc(
                    {
                        "jsonrpc": "2.0",
                        "id": 7,
                        "method": "tools/call",
                        "params": {
                            "name": "holmes_plan",
                            "arguments": {
                                "action": "claim",
                                "case_dir": str(case_dir),
                                "known_revision": up_body["revision"],
                                "payload": {"worker_id": "mcp-w1"},
                            },
                        },
                    }
                )
                claim_body = json.loads(claim_r["result"]["content"][0]["text"])
                self.assertTrue(claim_body["ok"])
                self.assertIn("jit_micro_lens", claim_body)
                att_id = claim_body["attempt_id"]

                # `settle_and_next` via MCP
                settle_r = rpc(
                    {
                        "jsonrpc": "2.0",
                        "id": 8,
                        "method": "tools/call",
                        "params": {
                            "name": "holmes_settle",
                            "arguments": {
                                "action": "settle_and_next",
                                "case_dir": str(case_dir),
                                "payload": {
                                    "attempt_id": att_id,
                                    "intent_id": "int-mcp-1",
                                    "lease_owner": "mcp-w1",
                                    "verdict": {"kind": "recon_mapped", "summary": "Completed MCP check"},
                                },
                            },
                        },
                    }
                )
                settle_body = json.loads(settle_r["result"]["content"][0]["text"])
                self.assertTrue(settle_body["ok"])
                self.assertIn("next_frontier", settle_body)
            finally:
                proc.stdin.close()
                proc.stdout.close()
                if proc.stderr is not None:
                    proc.stderr.close()
                proc.wait(timeout=5)

            # 3. Verify 1:1 isomorphic CLI (`core/cli.py`) on the exact same Case
            cli_status = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(CLI_SCRIPT),
                    "holmes_case",
                    "status",
                    "--case-dir",
                    str(case_dir),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(cli_status.returncode, 0, cli_status.stderr)
            cli_out = json.loads(cli_status.stdout)
            self.assertTrue(cli_out["ok"])
            self.assertEqual(cli_out["install_root"], INSTALL_ROOT)

            # 4. Verify CLI works identically on a V3 Case and passes `casebook.py verify`!
            if V3_CASEBOOK_CLI.is_file():
                v3_dir = Path(tmp) / "cli-v3-case"
                cli_open_v3 = subprocess.run(
                    [
                        sys.executable,
                        "-B",
                        str(CLI_SCRIPT),
                        "holmes_case",
                        "open",
                        "--case-dir",
                        str(v3_dir),
                        "--json",
                        json.dumps(
                            {
                                "case_id": "cli-v3-e2e",
                                "objective": "Verify CLI V3 roundtrip",
                                "ledger_format": "v3",
                                "targets": [{"kind": "web_origin", "origin": self.origin}],
                            }
                        ),
                    ],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(cli_open_v3.returncode, 0, cli_open_v3.stderr)
                ver_v3 = subprocess.run(
                    [sys.executable, str(V3_CASEBOOK_CLI), "verify", str(v3_dir)],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(ver_v3.returncode, 0, ver_v3.stderr)
                self.assertTrue(json.loads(ver_v3.stdout).get("ok"))


if __name__ == "__main__":
    unittest.main()
