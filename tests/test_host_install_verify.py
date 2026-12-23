"""Hermetic P4 tests for SKILL.md & micro-lens budgets, seed Mind Palace,
Claude Code / Grok CLI / ZCode idempotent installation, fenced AGENTS.md preservation,
single-tree drift detection, Claude Code hooks, dist packaging, and cross-host V3/V4 handoff.

All installer invocations use isolated `tempfile.TemporaryDirectory()` as `--home-dir`
and never touch the real user home directory.
"""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path
from typing import Any, Dict

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from core.ledger.router import DualLedgerStore
from core.mcp_server import PLUGIN_VERSION, dispatch_tool, select_jit_micro_lens
from core.mind_palace import EPISTEMIC_PRIOR_NOTICE
from core.models import Intent, IntentKind, SurfaceProfile
from scripts.install_host import (
    MAX_LENS_TOKENS,
    MAX_SKILL_TOKENS,
    REQUIRED_LENSES,
    ZCODE_END_MARKER,
    ZCODE_START_MARKER,
    estimate_tokens,
)

INSTALL_SCRIPT = REPO_ROOT / "scripts" / "install_host.py"
RUST_HOLMES_BIN = Path(
    os.environ.get("HOLMES_V4_BIN")
    or (REPO_ROOT.parent / "holmes-v4" / "target" / "release" / "holmes")
)
V3_CASEBOOK_CLI = Path(
    os.environ.get("HOLMES_V3_CASEBOOK")
    or (Path.home() / ".gemini" / "config" / "skills" / "holmes-pentest" / "scripts" / "casebook.py")
)


def _mcp_call(mcp_script: Path, method_calls: list[Dict[str, Any]]) -> list[Dict[str, Any]]:
    proc = subprocess.Popen(
        [sys.executable, "-B", str(mcp_script)],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    assert proc.stdin is not None and proc.stdout is not None
    replies: list[Dict[str, Any]] = []
    try:
        for req in method_calls:
            proc.stdin.write((json.dumps(req) + "\n").encode("utf-8"))
            proc.stdin.flush()
            line = proc.stdout.readline()
            replies.append(json.loads(line.decode("utf-8")))
    finally:
        proc.stdin.close()
        proc.stdout.close()
        if proc.stderr is not None:
            proc.stderr.close()
        proc.wait(timeout=5)
    return replies


class TestHostInstallVerify(unittest.TestCase):
    def test_skill_and_micro_lenses_token_budgets_and_auto_seed_palace(self) -> None:
        skill_text = (REPO_ROOT / "SKILL.md").read_text(encoding="utf-8")
        skill_tokens = estimate_tokens(skill_text)
        self.assertLessEqual(
            skill_tokens,
            MAX_SKILL_TOKENS,
            f"SKILL.md exceeded {MAX_SKILL_TOKENS} tokens (got {skill_tokens})",
        )

        for lname in REQUIRED_LENSES:
            ltext = (REPO_ROOT / "lenses" / lname).read_text(encoding="utf-8")
            ltoks = estimate_tokens(ltext)
            self.assertLessEqual(
                ltoks,
                MAX_LENS_TOKENS,
                f"lenses/{lname} exceeded {MAX_LENS_TOKENS} tokens (got {ltoks})",
            )

        with tempfile.TemporaryDirectory() as tmp:
            # Verify all 5 JIT micro-lenses load from disk cleanly
            web_store = DualLedgerStore.open_case(
                case_dir=Path(tmp) / "web-case",
                case_id="case-lens-web",
                objective="Verify disk micro-lens selection",
                targets=[{"kind": "web_origin", "origin": "https://app.lens.test"}],
            )
            st_web = web_store.load_state()
            self.assertEqual(
                select_jit_micro_lens(
                    st_web, Intent(id="i1", title="Map routes", description="Recon", kind=IntentKind.MODULE_MAP.value)
                )["lens_id"],
                "lens_web_recon",
            )
            self.assertEqual(
                select_jit_micro_lens(
                    st_web,
                    Intent(
                        id="i2",
                        title="SPA signing",
                        description="Observe WebCrypto",
                        kind=IntentKind.DEEP_DIVE.value,
                        surface_profile=SurfaceProfile.SCRIPT_CRYPTO.value,
                    ),
                )["lens_id"],
                "lens_spa_crypto",
            )
            self.assertEqual(
                select_jit_micro_lens(
                    st_web, Intent(id="i3", title="Diff test", description="Check ACL", kind=IntentKind.DEEP_STRIKE.value)
                )["lens_id"],
                "lens_stateful_diff",
            )
            self.assertEqual(
                select_jit_micro_lens(
                    st_web,
                    Intent(
                        id="i4",
                        title="Race test",
                        description="Concurrent voucher check",
                        kind=IntentKind.DEEP_STRIKE.value,
                        risk_area="business_logic",
                    ),
                )["lens_id"],
                "lens_async_race",
            )

            repo_store = DualLedgerStore.open_case(
                case_dir=Path(tmp) / "repo-case",
                case_id="case-lens-repo",
                objective="Whitebox slice check",
                targets=[{"kind": "repo_path", "id": "r1", "path": tmp}],
            )
            lens_wb = select_jit_micro_lens(repo_store.load_state(), None)
            self.assertEqual(lens_wb["lens_id"], "lens_whitebox_slice")
            self.assertIn("whitebox_slice", lens_wb["guidance"])

            # Auto-seed MindPalace on fresh Case via `holmes_cognition(palace_search)`
            palace_res = dispatch_tool(
                "holmes_cognition",
                {
                    "action": "palace_search",
                    "case_dir": str(Path(tmp) / "web-case"),
                    "payload": {"text": "envelope calibration soft200"},
                },
            )
            self.assertTrue(palace_res["ok"])
            self.assertGreaterEqual(len(palace_res["hits"]), 1)
            self.assertEqual(palace_res["hits"][0]["epistemic_notice"], EPISTEMIC_PRIOR_NOTICE)

    def test_p0_three_hosts_idempotent_install_fenced_zcode_agents_and_single_tree_drift(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fake_home = Path(tmp) / "fake_home"
            fake_home.mkdir()

            # Pre-populate custom ZCode AGENTS.md content BEFORE and AFTER to verify zero clobber
            zcode_agents = fake_home / ".zcode" / "AGENTS.md"
            zcode_agents.parent.mkdir(parents=True)
            pre_header = "# My Personal ZCode Rules\nAlways keep TypeScript strict mode enabled.\n"
            zcode_agents.write_text(pre_header, encoding="utf-8")

            # Pre-populate unrelated MCP servers in all 3 hosts
            for rel in (".claude/mcp.json", ".grok/mcp.json", ".zcode/mcp.json"):
                mp = fake_home / rel
                mp.parent.mkdir(parents=True, exist_ok=True)
                mp.write_text(
                    json.dumps(
                        {
                            "customTopKey": "preserve-me",
                            "mcpServers": {
                                "existing-tool": {"command": "echo", "args": ["hello"]}
                            },
                        },
                        indent=2,
                    ),
                    encoding="utf-8",
                )

            # Run installer + --verify TWICE to verify full idempotency
            for run_idx in (1, 2):
                proc = subprocess.run(
                    [
                        sys.executable,
                        "-B",
                        str(INSTALL_SCRIPT),
                        "--home-dir",
                        str(fake_home),
                        "--hosts",
                        "claude-code,grok,zcode",
                        "--verify",
                    ],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(proc.returncode, 0, f"run {run_idx} failed:\n{proc.stdout}\n{proc.stderr}")
                rep = json.loads(proc.stdout)
                self.assertTrue(rep["ok"], f"verify report not ok: {rep}")
                for h in ("claude-code", "grok", "zcode"):
                    self.assertTrue(rep["hosts"][h]["verify"]["ok"])
                    self.assertEqual(rep["hosts"][h]["verify"]["checks"]["mcp_tool_count"], 6)
                    self.assertLess(rep["hosts"][h]["verify"]["checks"]["mcp_schema_bytes"], 4096)

                # After first install, append a user footer AFTER the fenced block and confirm run 2 preserves it!
                if run_idx == 1:
                    with zcode_agents.open("a", encoding="utf-8") as fh:
                        fh.write("\n## Post-Block User Footer\nKeep this footer intact!\n")

            agents_after = zcode_agents.read_text(encoding="utf-8")
            self.assertIn("Always keep TypeScript strict mode enabled.", agents_after)
            self.assertIn("Keep this footer intact!", agents_after)
            self.assertEqual(agents_after.count(ZCODE_START_MARKER), 1)
            self.assertEqual(agents_after.count(ZCODE_END_MARKER), 1)

            # Pre-existing MCP server entries preserved in all 3 hosts
            for rel in (".claude/mcp.json", ".grok/mcp.json", ".zcode/mcp.json"):
                doc = json.loads((fake_home / rel).read_text(encoding="utf-8"))
                self.assertEqual(doc.get("customTopKey"), "preserve-me")
                self.assertIn("existing-tool", doc["mcpServers"])
                self.assertIn("holmes-plugin", doc["mcpServers"])

            # Simulate single-tree drift in Grok MCP config -> `--verify-only` MUST fail with SINGLE_TREE_DRIFT!
            grok_mcp = fake_home / ".grok" / "mcp.json"
            drifted = json.loads(grok_mcp.read_text(encoding="utf-8"))
            drifted["mcpServers"]["holmes-plugin"]["args"] = ["-B", str(REPO_ROOT / "core" / "mcp_server.py")]
            grok_mcp.write_text(json.dumps(drifted, indent=2), encoding="utf-8")

            drift_proc = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(INSTALL_SCRIPT),
                    "--home-dir",
                    str(fake_home),
                    "--hosts",
                    "grok",
                    "--verify-only",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(drift_proc.returncode, 0)
            drift_rep = json.loads(drift_proc.stdout)
            self.assertFalse(drift_rep["ok"])
            self.assertTrue(
                any("SINGLE_TREE_DRIFT" in e for e in drift_rep["hosts"]["grok"]["verify"]["errors"])
            )

            # Test `--export-dist` release tarball + sha256 verification
            dist_dir = Path(tmp) / "dist"
            dist_proc = subprocess.run(
                [sys.executable, "-B", str(INSTALL_SCRIPT), "--export-dist", str(dist_dir)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(dist_proc.returncode, 0, dist_proc.stderr)
            dist_info = json.loads(dist_proc.stdout)
            archive = Path(dist_info["archive_path"])
            self.assertTrue(archive.is_file())
            self.assertEqual(hashlib.sha256(archive.read_bytes()).hexdigest(), dist_info["sha256"])
            with tarfile.open(archive, "r:gz") as tf:
                names = set(tf.getnames())
                self.assertIn("holmes-plugin/SKILL.md", names)
                self.assertIn("holmes-plugin/core/mcp_server.py", names)
                self.assertIn("holmes-plugin/lenses/web_recon.md", names)
                self.assertIn("holmes-plugin/scripts/install_host.py", names)
                self.assertFalse(any("__pycache__" in n for n in names))

    def test_cross_host_case_handoff_claude_grok_zcode_hooks_and_dual_format(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fake_home = Path(tmp) / "fake_home"
            inst = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(INSTALL_SCRIPT),
                    "--home-dir",
                    str(fake_home),
                    "--hosts",
                    "claude-code,grok,zcode",
                    "--verify",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(inst.returncode, 0, inst.stdout + inst.stderr)

            claude_root = fake_home / ".claude" / "skills" / "holmes-plugin"
            grok_root = fake_home / ".grok" / "skills" / "holmes-plugin"
            zcode_root = fake_home / ".agents" / "skills" / "holmes-plugin"

            # 1. Open V4 Case & upsert Intent from installed Claude Code MCP server
            v4_case = Path(tmp) / "cross-host-v4"
            c_replies = _mcp_call(
                claude_root / "core" / "mcp_server.py",
                [
                    {
                        "jsonrpc": "2.0",
                        "id": 1,
                        "method": "tools/call",
                        "params": {
                            "name": "holmes_case",
                            "arguments": {
                                "action": "open",
                                "case_dir": str(v4_case),
                                "payload": {
                                    "case_id": "cross-host-v4",
                                    "objective": "Verify Claude -> Grok -> ZCode handoff",
                                    "targets": [{"kind": "web_origin", "origin": "https://handoff.acme.test"}],
                                },
                            },
                        },
                    },
                    {
                        "jsonrpc": "2.0",
                        "id": 2,
                        "method": "tools/call",
                        "params": {
                            "name": "holmes_plan",
                            "arguments": {
                                "action": "upsert_intent",
                                "case_dir": str(v4_case),
                                "payload": {
                                    "id": "int-handoff-1",
                                    "title": "Map tenant routes on /api/v1/projects",
                                    "description": "Cross-host continuity intent",
                                    "kind": "module_map",
                                    "target": "https://handoff.acme.test/api/v1/projects",
                                },
                            },
                        },
                    },
                ],
            )
            open_body = json.loads(c_replies[0]["result"]["content"][0]["text"])
            self.assertTrue(open_body["ok"])
            self.assertEqual(os.path.realpath(open_body["install_root"]), os.path.realpath(str(claude_root)))
            up_body = json.loads(c_replies[1]["result"]["content"][0]["text"])
            self.assertTrue(up_body["ok"])
            rev_after_claude = up_body["revision"]

            # 2. Verify Claude Code hooks (`session_anchor_hook.py` & `pre_tool_gate_hook.py`)
            hook_env = dict(os.environ, HOLMES_CASE_DIR=str(v4_case))
            anchor_hook = subprocess.run(
                [sys.executable, "-B", str(claude_root / "hooks" / "session_anchor_hook.py")],
                env=hook_env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(anchor_hook.returncode, 0, anchor_hook.stderr)
            hook_out = json.loads(anchor_hook.stdout)
            self.assertEqual(hook_out["holmes_anchor"]["case_id"], "cross-host-v4")
            self.assertEqual(hook_out["holmes_anchor"]["revision"], rev_after_claude)

            gate_block = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(claude_root / "hooks" / "pre_tool_gate_hook.py"),
                    "--url",
                    "https://blocked.external.test/secret",
                ],
                env=hook_env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(gate_block.returncode, 2)
            self.assertIn("out_of_scope", gate_block.stderr)

            gate_allow = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(claude_root / "hooks" / "pre_tool_gate_hook.py"),
                    "--url",
                    "https://handoff.acme.test/api/v1/projects",
                ],
                env=hook_env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(gate_allow.returncode, 0, gate_allow.stderr)

            # 3. Hand off to installed Grok CLI MCP server: stale revision -> RESUME_REQUIRED, then claim!
            g_replies = _mcp_call(
                grok_root / "core" / "mcp_server.py",
                [
                    {
                        "jsonrpc": "2.0",
                        "id": 1,
                        "method": "tools/call",
                        "params": {
                            "name": "holmes_plan",
                            "arguments": {
                                "action": "claim",
                                "case_dir": str(v4_case),
                                "known_revision": 1,
                                "payload": {"worker_id": "grok-w1"},
                            },
                        },
                    },
                    {
                        "jsonrpc": "2.0",
                        "id": 2,
                        "method": "tools/call",
                        "params": {
                            "name": "holmes_plan",
                            "arguments": {
                                "action": "claim",
                                "case_dir": str(v4_case),
                                "known_revision": rev_after_claude,
                                "payload": {"worker_id": "grok-w1"},
                            },
                        },
                    },
                ],
            )
            stale_body = json.loads(g_replies[0]["result"]["content"][0]["text"])
            self.assertFalse(stale_body["ok"])
            self.assertEqual(stale_body["error_code"], "RESUME_REQUIRED")

            claim_body = json.loads(g_replies[1]["result"]["content"][0]["text"])
            self.assertTrue(claim_body["ok"])
            att_id = claim_body["attempt_id"]

            # 4. Hand off to installed ZCode CLI to settle cleanly!
            z_settle = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(zcode_root / "core" / "cli.py"),
                    "holmes_settle",
                    "settle_and_next",
                    "--case-dir",
                    str(v4_case),
                    "--json",
                    json.dumps(
                        {
                            "attempt_id": att_id,
                            "intent_id": "int-handoff-1",
                            "lease_owner": "grok-w1",
                            "verdict": {"kind": "recon_mapped", "summary": "Cross-host settlement complete"},
                        }
                    ),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(z_settle.returncode, 0, z_settle.stdout + z_settle.stderr)
            self.assertTrue(json.loads(z_settle.stdout)["ok"])

            # 5. Validate cross-host V4 Case with REAL Rust holmes-v4 binary!
            if RUST_HOLMES_BIN.is_file():
                p_stat = subprocess.run(
                    [str(RUST_HOLMES_BIN), "status", str(v4_case)],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(p_stat.returncode, 0, p_stat.stderr)

            # 6. V3 Case cross-host handoff (Claude Code CLI -> ZCode MCP -> real V3 casebook.py verify)
            if V3_CASEBOOK_CLI.is_file():
                v3_case = Path(tmp) / "cross-host-v3"
                v3_open = subprocess.run(
                    [
                        sys.executable,
                        "-B",
                        str(claude_root / "core" / "cli.py"),
                        "holmes_case",
                        "open",
                        "--case-dir",
                        str(v3_case),
                        "--json",
                        json.dumps(
                            {
                                "case_id": "cross-v3",
                                "objective": "Cross-host V3 handoff check",
                                "ledger_format": "v3",
                                "targets": [{"kind": "web_origin", "origin": "https://legacy.acme.test"}],
                            }
                        ),
                    ],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(v3_open.returncode, 0, v3_open.stderr)

                z_v3_replies = _mcp_call(
                    zcode_root / "core" / "mcp_server.py",
                    [
                        {
                            "jsonrpc": "2.0",
                            "id": 1,
                            "method": "tools/call",
                            "params": {
                                "name": "holmes_plan",
                                "arguments": {
                                    "action": "upsert_intent",
                                    "case_dir": str(v3_case),
                                    "payload": {
                                        "id": "int-v3-handoff",
                                        "title": "Inspect legacy billing API",
                                        "description": "Added via ZCode MCP onto Claude-opened V3 case",
                                        "kind": "explore",
                                    },
                                },
                            },
                        }
                    ],
                )
                self.assertTrue(json.loads(z_v3_replies[0]["result"]["content"][0]["text"])["ok"])

                ver_v3 = subprocess.run(
                    [sys.executable, str(V3_CASEBOOK_CLI), "verify", str(v3_case)],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(ver_v3.returncode, 0, ver_v3.stderr)
                self.assertTrue(json.loads(ver_v3.stdout).get("ok"))

    def test_uninstall_legacy_and_real_claude_json_and_grok_config_toml(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fake_home = Path(tmp) / "fake_home"
            fake_home.mkdir()

            # Seed legacy Claude Code files + dual .claude.json configs + unrelated MCP servers
            (fake_home / ".claude" / "skills" / "holmes-pentest").mkdir(parents=True)
            (fake_home / ".claude" / "skills" / "holmes-pentest" / "SKILL.md").write_text("legacy", encoding="utf-8")
            (fake_home / ".claude" / "rules").mkdir(parents=True)
            (fake_home / ".claude" / "rules" / "holmes-pentest-continuity.md").write_text("old rule", encoding="utf-8")
            (fake_home / ".claude" / "hooks").mkdir(parents=True)
            (fake_home / ".claude" / "hooks" / "holmes-session-start.py").write_text("print('old')", encoding="utf-8")

            (fake_home / ".claude.json").write_text(
                json.dumps(
                    {
                        "userSetting": True,
                        "mcpServers": {
                            "holmes-runtime": {"type": "stdio", "command": "python3", "args": ["old.py"]},
                            "pencil": {"type": "stdio", "command": "/bin/pencil", "args": []},
                        },
                    },
                    indent=2,
                ),
                encoding="utf-8",
            )
            (fake_home / ".claude" / ".claude.json").write_text(
                json.dumps(
                    {
                        "mcpServers": {
                            "pencil": {"type": "stdio", "command": "/bin/pencil", "args": []},
                            "chrome-hook": {"type": "stdio", "command": "python3", "args": ["ch.py"]},
                            "holmes-runtime": {"type": "stdio", "command": "python3", "args": ["old.py"]},
                        },
                    },
                    indent=2,
                ),
                encoding="utf-8",
            )

            # Seed legacy Grok CLI files + realistic config.toml with comments, unrelated sections & legacy runtime
            (fake_home / ".grok" / "skills" / "holmes-pentest").mkdir(parents=True)
            (fake_home / ".grok" / "skills" / "holmes-pentest" / "SKILL.md").write_text("legacy", encoding="utf-8")
            (fake_home / ".grok" / "rules").mkdir(parents=True)
            (fake_home / ".grok" / "rules" / "holmes-pentest-continuity.md").write_text("old grok rule", encoding="utf-8")
            grok_toml = fake_home / ".grok" / "config.toml"
            grok_toml.write_text(
                '# User custom Grok config\n'
                '[models]\n'
                'default = "glm-5.4"\n\n'
                '[model."glm-5.4"]\n'
                'temperature = 0.2\n\n'
                '[mcp_servers.holmes-runtime]\n'
                'command = "python3"\n'
                'args = ["/old/holmes_runtime.py"]\n'
                'enabled = true\n\n'
                '[mcp_servers.holmes-runtime.env]\n'
                'OLD_FLAG = "1"\n\n'
                '[mcp_servers.chrome-hook]\n'
                'command = "python3"\n'
                'args = ["/opt/chrome-hook/server.py"]\n'
                'enabled = true\n\n'
                '[mcp_servers.chrome-hook.env]\n'
                'CHROME_HOOK_PROJECT = "demo"\n',
                encoding="utf-8",
            )

            # Run --uninstall-legacy --verify TWICE to confirm cleanup + idempotency
            for run_idx in (1, 2):
                proc = subprocess.run(
                    [
                        sys.executable,
                        "-B",
                        str(INSTALL_SCRIPT),
                        "--home-dir",
                        str(fake_home),
                        "--hosts",
                        "claude-code,grok",
                        "--uninstall-legacy",
                        "--verify",
                    ],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(proc.returncode, 0, f"run {run_idx} failed:\n{proc.stdout}\n{proc.stderr}")
                rep = json.loads(proc.stdout)
                self.assertTrue(rep["ok"], f"report not ok: {rep}")
                if run_idx == 1:
                    self.assertIsNotNone(rep["hosts"]["claude-code"]["uninstall_legacy"]["backup_dir"])
                    self.assertIsNotNone(rep["hosts"]["grok"]["uninstall_legacy"]["backup_dir"])
                else:
                    self.assertIsNone(rep["hosts"]["claude-code"]["uninstall_legacy"]["backup_dir"])
                    self.assertIsNone(rep["hosts"]["grok"]["uninstall_legacy"]["backup_dir"])

            # Verify legacy artifacts removed and backed up
            self.assertFalse((fake_home / ".claude" / "skills" / "holmes-pentest").exists())
            self.assertFalse((fake_home / ".claude" / "rules" / "holmes-pentest-continuity.md").exists())
            self.assertFalse((fake_home / ".claude" / "hooks" / "holmes-session-start.py").exists())
            self.assertFalse((fake_home / ".grok" / "skills" / "holmes-pentest").exists())
            self.assertFalse((fake_home / ".grok" / "rules" / "holmes-pentest-continuity.md").exists())

            # Verify Claude Code real configs preserved unrelated servers and registered holmes-plugin
            top_claude = json.loads((fake_home / ".claude.json").read_text(encoding="utf-8"))
            self.assertTrue(top_claude.get("userSetting"))
            self.assertEqual(set(top_claude["mcpServers"].keys()), {"pencil", "holmes-plugin"})
            self.assertEqual(top_claude["mcpServers"]["holmes-plugin"]["type"], "stdio")

            nested_claude = json.loads((fake_home / ".claude" / ".claude.json").read_text(encoding="utf-8"))
            self.assertEqual(set(nested_claude["mcpServers"].keys()), {"pencil", "chrome-hook", "holmes-plugin"})

            # Verify Grok config.toml preserved comment, models, chrome-hook & env, removed holmes-runtime, added holmes-plugin
            toml_after = grok_toml.read_text(encoding="utf-8")
            self.assertIn("# User custom Grok config", toml_after)
            self.assertIn('[model."glm-5.4"]', toml_after)
            self.assertIn('[mcp_servers.chrome-hook.env]', toml_after)
            self.assertIn('CHROME_HOOK_PROJECT = "demo"', toml_after)
            self.assertNotIn("holmes-runtime", toml_after)
            self.assertIn("[mcp_servers.holmes-plugin]", toml_after)
            self.assertEqual(toml_after.count("[mcp_servers.holmes-plugin]"), 1)

            # Verify SINGLE_TREE_DRIFT detection in ~/.claude.json and ~/.grok/config.toml
            top_claude["mcpServers"]["holmes-plugin"]["args"] = ["-B", str(REPO_ROOT / "core" / "mcp_server.py")]
            (fake_home / ".claude.json").write_text(json.dumps(top_claude, indent=2), encoding="utf-8")
            drift_c = subprocess.run(
                [sys.executable, "-B", str(INSTALL_SCRIPT), "--home-dir", str(fake_home), "--hosts", "claude-code", "--verify-only"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(drift_c.returncode, 0)
            self.assertIn("SINGLE_TREE_DRIFT", drift_c.stdout)

            drifted_toml = toml_after.replace(
                str((fake_home / ".grok" / "skills" / "holmes-plugin" / "core" / "mcp_server.py").resolve()),
                str(REPO_ROOT / "core" / "mcp_server.py"),
            )
            grok_toml.write_text(drifted_toml, encoding="utf-8")
            drift_g = subprocess.run(
                [sys.executable, "-B", str(INSTALL_SCRIPT), "--home-dir", str(fake_home), "--hosts", "grok", "--verify-only"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(drift_g.returncode, 0)
            self.assertIn("SINGLE_TREE_DRIFT", drift_g.stdout)


if __name__ == "__main__":
    unittest.main()
