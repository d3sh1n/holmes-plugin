# JIT Micro-Lens: `spa_crypto`

- **Delegate Interactive Flows to Host Browser MCP**: Use the host's native browser tools (`chrome-hook`, Playwright, or DevTools MCP) to observe SPA auth handshakes, WebCrypto/client-side request signing, and dynamic nonces.
- **Zero-Ceremony Traffic Bridge**: Pass observed request/response pairs directly into `holmes_experiment(action="ingest_exchange", payload={"request": ..., "response": ..., "save_as_auth_profile": "<role>"})`.
- **Vault-Safe Session Activation**: `save_as_auth_profile` stores credentials strictly in `0600` `vault/auth_profiles.json` (zero plaintext in `events.jsonl`), records opaque BLAKE3 fingerprints, binds a verified `auth_session` `CapabilityContract`, and wakes `Parked` downstream intents in `0ms`.
- **Disjoint Cryptographic Contracts**: Keep passive key/algorithm discovery (`cipher_info_leak`) distinct from verified signing capability (`request_signer`).
