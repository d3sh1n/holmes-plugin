# holmes-plugin

Portable, zero-dependency Python 3.10+ **cognitive kernel, V3/V4 dual-generation event ledger, 6-Band VoI dynamic planner, and deterministic truth-gate plugin/skill** for third-party AI Agents (**Claude Code**, **Grok CLI**, **ZCode**, and compatible MCP/CLI hosts).

Runs **100% detached from the `holmes` Rust binary** while maintaining byte-level ledger compatibility with both **Holmes V3** (`case.json` + SHA-256 `events.jsonl`) and **Holmes V4** (BLAKE3 `events.jsonl`).

## Highlights

- **Dual-Generation Ledger Compatibility (`core/ledger/`)**: Auto-detects Holmes V3 and V4 Cases in-place without breaking hash chains, folds both into one unified 4th-gen `CaseState`, rebuilds `workspace/RECON_STATE.md` (`<= 11.5 KB`) & `logs/projection_index.sqlite`, and provides read-only lossless `upgrade_v3_to_v4`.
- **Dynamic Cognitive Planning (`core/planner.py`)**: Strict 6-Band priority hierarchy, Worker role clamps, typed `CapabilityContract` & conjunctive `PrerequisiteSet` (disjoint `request_signer` vs `cipher_info_leak`), single-hop authorized `CrossOriginTrustEdge`, bounded `k <= 2` backward missing-subgoal discounting (`gamma = 0.75`, `0..=30` clamped, `sink_id`-deduplicated), anti-401/403-bias IDS/VoI ranking, closed-hypothesis auto-pruning, and evidence-aware `StallGuard`.
- **Three Deterministic Gates + Zero-Ceremony Harness (`core/gates.py`, `core/harness/holmes_harness.py`)**:
  - **Risk Gate #1**: 4-pass canonical path normalization, `DenyRule` before `Scope`, real-phone SMS block (`10000000000` synthetic allow), 5-kind `TargetSpec` enforcement, and clean-room external intel leak filter.
  - **Truth Gate #2**: `canonical_claim_hash` semantic curation guard, Tier-1 clean-context replay (Gate A envelope/Soft-404 + Gate B homomorphic sentinel negative control), de-narrativized `BlindBundle`, and `!tier1_passed` hard block.
  - **Truth Gate #3**: Lease-fenced atomic CAS settlement (`AttemptSettlementCommitted`), symmetric Owner `2xx` + non-auth header audit (`MissingOwnerControl` / `CsrfOrSignature` automatic downgrade), and `0600` Vault secret isolation.
- **6 High-Cohesion Facade Tools (`< 4 KB` total JSON Schema)**: `holmes_case`, `holmes_plan`, `holmes_cognition`, `holmes_experiment`, `holmes_settle`, `holmes_finding` — exposed 1:1 via `core/mcp_server.py` (`stdio` JSON-RPC 2.0) and `core/cli.py`, protected by single-tree version lock and `RESUME_REQUIRED` compaction fencing.
- **5 Context-Triggered JIT Micro-Lenses (`lenses/`)** & **Cross-Case Redacted Mind Palace (`core/mind_palace.py`)**.

## Installation (P0 Priority Hosts: Claude Code, Grok CLI, ZCode)

Install into all three P0 hosts and run live single-tree MCP self-verification:

```bash
python3 -B scripts/install_host.py --hosts claude-code,grok,zcode --verify
```

To safely back up and uninstall legacy `holmes-pentest` / `holmes-runtime` installations before installing `holmes-plugin`:

```bash
python3 -B scripts/install_host.py --hosts claude-code,grok --uninstall-legacy --verify
```

Preview without modifying files (`--dry-run`), install into an isolated directory (`--home-dir`), or export a release tarball (`--export-dist`):

```bash
python3 -B scripts/install_host.py --hosts all --dry-run
python3 -B scripts/install_host.py --export-dist ./dist
```

| Host | Skill / Plugin Tree | Global Continuity Rule | MCP Config |
| :--- | :--- | :--- | :--- |
| **Claude Code** | `~/.claude/skills/holmes-plugin/` (+ `.claude-plugin`, `agents/`, `hooks/`) | `~/.claude/rules/holmes-plugin-continuity.md` | `~/.claude.json` (+ `~/.claude/.claude.json` if present, `~/.claude/mcp.json`) |
| **Grok CLI** | `~/.grok/skills/holmes-plugin/` | `~/.grok/rules/holmes-plugin-continuity.md` | `~/.grok/config.toml` (`[mcp_servers.holmes-plugin]`) + `~/.grok/mcp.json` |
| **ZCode** | `~/.agents/skills/holmes-plugin/` | `~/.zcode/AGENTS.md` (idempotent fenced block) | `~/.zcode/mcp.json` |

## CLI Quickstart (1:1 Isomorphic with MCP)

```bash
python3 -B core/cli.py --list-tools
python3 -B core/cli.py holmes_case open --case-dir ./cases/demo --json '{"case_id":"demo","objective":"Authorized API check","targets":[{"kind":"web_origin","origin":"https://app.example.test"}]}'
python3 -B core/cli.py holmes_case attach --case-dir ./cases/demo
python3 -B core/cli.py holmes_plan frontier --case-dir ./cases/demo
```

## Running Tests

```bash
python3 -B -m unittest discover -s tests -v
```

## License

MIT — see [LICENSE](LICENSE). Authorized security testing and research only.
