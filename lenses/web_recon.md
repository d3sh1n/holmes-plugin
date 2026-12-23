# JIT Micro-Lens: `web_recon`

- **Contract Extraction First**: Read entry HTML config, JS chunk imports, OpenAPI/GraphQL schemas, and API client wrappers to map exact routes, HTTP methods, and required custom headers before probing. Never brute-force ungrounded paths.
- **Origin & Envelope Calibration**: Run `holmes_experiment(action="calibrate_baseline")` on each new origin to record Canary Soft-404 signatures and HTTP `200` JSON business-denial codes (`origin_envelope_calibrated`).
- **Structured Mapping**: Batch `>= 5` discovered routes through `holmes_experiment(action="batch_probe")` to populate wire endpoint coverage and response JSON keys (`ParameterDataflowGraph`).
- **Grounded Modeling**: Upsert `ProductModel` entries only with real non-auth-wall `artifact_hashes`; log blocked surfaces as explicit `Gap`s rather than guessing schemas.
