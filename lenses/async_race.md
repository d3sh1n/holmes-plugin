# JIT Micro-Lens: `async_race`

- **Single-Use Token Hydration**: Mint fresh per-request nonces, checkout handles, or idempotency keys in setup steps before issuing a concurrent cohort.
- **Coordinated Barrier Burst**: Execute concurrent probes via `differential_run(perturbation={"kind": "concurrent_race", "concurrency": N})` or `wire_plan` only when `BoundaryPolicy.allow_http_race` authorizes concurrency on the target scope.
- **Mandatory Ledger Readback**: Never conclude a concurrency defect solely because multiple requests returned HTTP `200 {"accepted": true}`. Always run a post-burst readback GET against the authoritative balance, quota, or entity state (`expect_json_pointer_ne_var` / `readback_arm`) to verify persistent state divergence.
- **Bounded Minimal Proof**: Use the smallest cohort size needed to verify atomicity; stop immediately once confirmed or refuted.
