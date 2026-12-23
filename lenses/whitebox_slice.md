# JIT Micro-Lens: `whitebox_slice`

- **Orthogonal Source Slicing**: Partition authorized `repo_path` targets into focused 3–8 file slices tracing route registration -> authentication/authorization middleware -> controller/service handler -> persistence or outbound sink.
- **Sibling Handler Comparison**: Compare guard decorators, tenant filters, and input validators across sibling endpoints handling the same entity family to spot missing invariants systematically.
- **Structured Static Proof**: Propose confirmed source-level issues with `verification={"kind": "static_code_proof", "repo_target_id": "...", "file_path": "...", "start_line": N, "end_line": M, "dataflow_summary": "...", "trace_spans": [...], "preconditions": [...]}` (max 8 `trace_spans`, max 8 `preconditions`).
- **Optional Offline Harness**: When feasible, attach a bounded local unit-test command (`harness_command` + `expect_harness_stdout_contains`) to elevate assurance to `dynamic_reproduced`.
