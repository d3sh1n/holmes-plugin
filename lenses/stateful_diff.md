# JIT Micro-Lens: `stateful_diff`

- **Physical-Anchor Baseline First**: Establish a verified Owner `2xx BusinessSuccess` exchange on the target route before running any cross-role, cross-object, or state-order perturbation.
- **100% Symmetric Cloning**: Always use `holmes_experiment(action="differential_run")` so every non-auth business header (`X-CSRF-Token`, `X-Tenant-Version`, `Content-Type`) and the full JSON body skeleton are cloned identically while mutating one declared variable.
- **Write-A Read-B Persistent Verification**: Pair state-mutating requests with `readback_arm` to compute RFC 6901 JSON Pointer diffs before and after the write, filtering out idempotent HTTP `200` echo responses with no persistent state change.
- **Anti-False-Negative Settlement**: Never claim `Narrowed`/`RuledOut` on ownerless `403/422` or header-asymmetric denials; settle honestly as `Opaque(missing_owner_control | csrf_or_signature)` and record an open `Gap`.
