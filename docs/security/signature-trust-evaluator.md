# Signature trust evaluator

The LKFM trust evaluator is a deterministic policy layer around injected evidence
providers. It is deliberately not a cryptographic implementation and does not
download evidence, retrieve keys, contact revocation services, or promote artifacts.

## Inputs

- Exact artifact digest (sha256 followed by 64 lowercase hexadecimal characters).
- Signature evidence URI, signer identity, key fingerprint and algorithm.
- Versioned policy identity with an explicit algorithm allowlist and signer-to-key
  fingerprint allowlist.
- Injected signature verifier returning a boolean verification result and the
  exact digest covered by the signature.
- Injected revocation checker returning good, revoked, unknown or not-checked.

## Decision rules

- A signer/key pair or algorithm outside policy is rejected.
- Invalid signatures, digest mismatch and revoked keys are rejected.
- Missing/malformed verifier evidence, verifier exceptions, revocation lookup
  failures, and unknown/not-checked revocation state are indeterminate.
- Only a valid signature over the exact requested artifact digest, from an
  allowlisted signer/key, with revocation status good, yields verified.
- Invalid API inputs raise ValueError; callers must treat that as no trust
  decision and must not promote the artifact.

## Security boundary

The evaluator returns evidence conforming to the trust-decision schema. It does
not prove that an injected verifier or revocation provider is trustworthy, define
trust-root rotation, enforce transparency-log freshness, or authorize staging,
installation, module loading, boot changes, or activation. Production adapters
must be independently reviewed, pinned, tested offline and in disposable
environments. No secrets or private signing keys belong in LKFM policy files.


## Binding a trust decision to an artifact

`bind_verified_signature_to_artifact(artifact, decision)` creates a copy of the
artifact and records the complete trust decision under `signature.trust_decision`.
It accepts only a `verified` decision whose artifact digest exactly matches the
artifact digest and whose signer identity, key fingerprint, and evidence URI are
present. It also sets the artifact signature identity/evidence fields from that
decision rather than accepting caller-supplied replacements.

The helper does not change qualification or lifecycle state. The artifact schema
requires a verified trust-decision binding before an artifact can claim the
qualified or staged/installed/active states. Cross-field equality is enforced by
the helper and must also be enforced by any independent artifact consumer.


The binding helper is intentionally not a qualification engine. A caller must
run all independent build, target, test, vulnerability, and security checks
before setting qualification status. The schema is a structural contract;
consumers must compare the nested trust decision digest and signer/evidence
fields to the enclosing artifact rather than trusting duplicated strings.


## Versioned trust policy contract

`schemas/lkfm/signature-trust-policy.schema.json` defines a versioned policy
record with explicit, non-empty algorithm and signer-key fingerprint allowlists.
Only public SHA-256 fingerprints are stored; private keys, access tokens, and
other credentials must remain in dedicated signing infrastructure. The evaluator
consumes this policy shape through dependency injection. The schema does not
provision trust roots, rotate keys, or establish the security of the verifier or
revocation provider.


The policy schema is validated by the repository's full unittest discovery. It
is not a runtime trust-root store and does not imply that any fingerprint is
currently controlled by a verified signer.


## Ed25519 detached-signature verifier

LKFM provides an optional `Ed25519EnvelopeVerifier` using the maintained
`cryptography` package. It verifies a version-1 LKFM detached-signature envelope
over canonical JSON containing the exact artifact digest, signer identity,
algorithm, and public-key fingerprint. The fingerprint is recomputed from the
resolved raw Ed25519 public key before signature checking.

Evidence loading and public-key resolution are injected callables. The verifier
does not fetch URLs, open files, retrieve secrets, or access private keys.
Callers must compute the artifact digest from the actual artifact bytes before
evaluation; this verifier authenticates the digest claim, not artifact storage
or transport. Revocation remains a separate injected provider and must return
`good` before the overall evaluator can return `verified`.

The optional dependency is declared in `requirements-security.txt`; development
tests include it. Production deployments must pin and review dependencies and
independently secure evidence/key resolvers.


Use `compute_artifact_digest(artifact_bytes)` to calculate the digest from the
actual byte sequence before evaluating signature evidence. Do not accept an
artifact digest copied from an untrusted manifest as a substitute for hashing
the artifact bytes being considered.


## Public trust-root lifecycle

`schemas/lkfm/trust-root-record.schema.json` defines public signer identity,
algorithm, key fingerprint, validity interval, provenance, lifecycle state,
and revocation evidence. It contains no private key material. Active roots require
a `good` revocation record with timestamp and evidence URI; revoked roots require
revocation evidence.

`TrustRootRevocationChecker` is an injected resolver adapter for the existing
signature trust evaluator. It returns `good` only for an active, in-window root
with fresh, evidence-backed good revocation status. Revoked roots return
`revoked`; suspended, retired, expired, stale, unavailable, or malformed
records return `unknown`, which keeps signature trust indeterminate.

This is a record/evaluation contract, not a key-management service. It does not
generate or store keys, rotate trust roots, publish revocations, or authenticate
the resolver's storage. Production root-store access and rotation require
independent controls and review.
