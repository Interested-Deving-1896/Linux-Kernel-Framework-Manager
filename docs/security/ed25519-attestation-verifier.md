# Ed25519 verification for vulnerability attestations

This adapter closes the cryptographic verification seam in the authenticated vulnerability evidence flow. It verifies the canonical attestation bytes using Ed25519 and a public key resolved by fingerprint.

Before signature verification, it requires an active, in-window trust-root record with the matching fingerprint and Ed25519 algorithm, plus a revocation checker result of good. Revoked or otherwise inactive roots are rejected. Missing roots, malformed trust metadata, unavailable key resolution, and unknown/stale revocation status raise an exception; the authenticated evidence evaluator converts verifier exceptions to indeterminate.

The public-key resolver must return exactly 32 raw Ed25519 public-key bytes. The adapter recomputes their SHA-256 fingerprint and compares it with the trust-root fingerprint before verification. The encoded signature must decode to exactly 64 bytes.

The adapter performs no network access, key generation, private-key loading, trust-root persistence, revocation lookup of its own, or scanner execution. Use SQLiteTrustRootStore.resolve as the root resolver and TrustRootRevocationChecker as the revocation checker, with an independently qualified public-key resolver. Tests use ephemeral keys and fake resolvers; they prove cryptographic behavior but do not qualify production key custody or authorization.
