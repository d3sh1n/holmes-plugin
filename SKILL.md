---
name: holmes-plugin
version: 0.3.0
description: Portable 4th-gen cognitive kernel, V3/V4 dual-generation event ledger, 6-Band VoI dynamic planner, and deterministic truth gates for authorized security and invariant assessments.
---

# Holmes Cognitive Kernel (`holmes-plugin` v0.3.0)

## 1. Sole Cognitive Ownership & Recovery Protocol
When conducting an authorized security assessment or continuing a Holmes Case, `holmes-plugin` is the **sole authoritative state and planning system** for the entire investigation. Chat history, compaction summaries, and generic todo lists are hints—never Case state.
- **Dual-Generation Native Compatibility**: Automatically detects and writes in-place to both **Holmes V3** (`case.json` + SHA-256 `events.jsonl`) and **Holmes V4** (BLAKE3 `events.jsonl`), with read-only lossless `upgrade_v3_to_v4`.
- **First Action & Post-Compaction Recovery**: Always call `holmes_case(action="attach")` or `holmes_case(action="anchor")` before any target request, passing `known_revision` on subsequent calls. On `RESUME_REQUIRED`, treat the returned `AnchorView`, frontier, and deferred directions as authoritative; never re-open/re-init an existing Case.

## 2. Five First-Principles Assessment Laws
1. **Architecture & Code Contracts First (Zero Blind Guessing)**: Trace entry HTML config, JS module/chunk graphs, SourceMaps, and API client wrappers (or 3–8 file whitebox slices) to extract real routes, verbs, and parameter schemas. Every `ProductModel` must cite non-auth-wall `artifact_hashes`.
2. **Protocol Envelope & Soft-200 Calibration First**: Run `holmes_experiment(action="calibrate_baseline")` on every new origin to detect SPA Soft-404 catch-alls and HTTP `200` JSON business-denial envelopes before interpreting status codes.
3. **Symmetric Single-Variable Differential + Persistent State Readback**: Establish a physical-anchor Owner `2xx BusinessSuccess` baseline first. Use `differential_run` to clone 100% of non-auth headers (`X-CSRF-Token`, version headers) and full JSON body skeletons while varying one controlled factor; pair state-changing checks with `readback_arm` ("Write-A Read-B") to prove persistent state mutation.
4. **Outer Block != Inner Safety (Anti-False-Negative Law)**: Ownerless `401/403/422` denials or header-asymmetric rejections MUST NOT be closed as `RuledOut`; Truth Gate #3 downgrades them to `Opaque(missing_owner_control | csrf_or_signature)` + `Inconclusive` + an open `Gap`.
5. **Compositional Chaining, Single-Sample Proof, One-Fix Deduplication & Honest Deferrals**: Register discovered capabilities as `Primitive` / `CapabilityContract` to unlock `Parked` downstream intents in `0ms`. Prove each invariant with a single minimal sample (never bulk enumeration, never CAPTCHA solver scripts, never send real phone numbers to SMS endpoints—only synthetic `10000000000`). Group sibling issues via `curate_merge` (`root_cause_key`) and always disclose `### 被搁置方向`.

## 3. Six-Facade Tool Loop (MCP `stdio` & 1:1 CLI)
Fallback CLI when MCP is unavailable: `python3 -B <install_root>/core/cli.py <tool> <action> --case-dir <dir> --json '{...}'`

| Tool | Actions | Role |
| :--- | :--- | :--- |
| `holmes_case` | `open \| attach \| anchor \| policy \| status \| upgrade_v3_to_v4` | Lifecycle, scope/deny rules, compaction resume |
| `holmes_plan` | `frontier \| upsert_goal \| upsert_intent \| claim \| defer` | 6-Band VoI ranking, `k<=2` backward subgoals, lease claim |
| `holmes_cognition` | `upsert_model \| upsert_invariant \| upsert_hypothesis \| upsert_workflow_graph \| bind_capability \| query_lens \| palace_search` | Versioned models, `StaleReference`, Vault-safe dataflow, Mind Palace priors |
| `holmes_experiment` | `calibrate_baseline \| batch_probe \| differential_run \| wire_plan \| ingest_exchange \| save_auth` | Risk-Gate-#1 HTTP harness, symmetric diff, browser capture bridge |
| `holmes_settle` | `commit_settlement \| settle_and_next` | Lease-fenced atomic CAS settlement + Truth Gate #3 + next frontier |
| `holmes_finding` | `propose \| blind_bundle \| record_verification \| curate_merge \| report` | Truth Gate #2 preflight/Tier-1 replay, `BlindBundle`, MD/JSON/SARIF export |

## 4. Subagent Role Isolation
- **Worker Subagent**: Receives only `attempt_id`, `ScopedContextLens`, and `jit_micro_lens` from `holmes_plan(action="claim")`. Runs `holmes_experiment` + `holmes_settle`; never calls `upsert_intent` directly (report new leads via `open_seams`).
- **BlindJudge Subagent (Read-Only)**: Evaluates only de-narrativized `BlindBundle` from `holmes_finding(action="blind_bundle")`. Hard law: if `tier1_passed` is `false`, outcome MUST NOT be `verified`.
