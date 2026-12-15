# Grype authenticated assessment pipeline

`lkfm.providers.grype_pipeline.evaluate_grype_evidence_pipeline` composes the
existing offline Grype adapters and authenticated vulnerability evidence gate.

## Evidence sequence

1. Accept exact Grype JSON report bytes, distribution manifest bytes, and
   database archive bytes from an external supervisor.
2. Verify the archive SHA-256 against the supplied manifest and require the
   report descriptor's database schema version and build timestamp to match.
3. Normalize the report while binding caller-observed artifact digest, source
   revision, target architecture, kernel release, assessment identity, and the
   supervisor's explicit process-completion signal.
4. Require the signed attestation to bind the normalized assessment and exact
   database archive bytes; pass its canonical payload to the injected verifier.
5. Apply the existing vulnerability policy only after signature verification.

## Fail-closed behavior

- Manifest/archive checksum mismatch or report/database metadata mismatch raises
  before signature verification or policy evaluation.
- Invalid/untrusted signatures are denied; unavailable trust or revocation
  evidence remains indeterminate through the existing verifier contract.
- Incomplete scanner execution cannot be upgraded to complete from report JSON.
- Findings remain open; Grype fix metadata is not treated as remediation.
- The output preserves exact report, manifest, and archive digests.

## Boundaries

This is an evidence-composition API, not a scanner supervisor. It does not
launch Grype, download or extract a database, authenticate the manifest
publisher by itself, create signing attestations, resolve production keys,
or perform kernel lifecycle operations. The injected Ed25519 verifier must
independently enforce trusted-root status, validity, and current revocation.
A production supervisor must safely acquire exact inputs, execute a pinned
scanner in a disposable environment, record its exit status, and produce a
signed attestation over the exact bytes and identities. That execution path
has not been run by these offline unit tests.
