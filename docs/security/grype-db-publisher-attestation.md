# Grype database publisher attestation

## Purpose

The existing Grype database snapshot adapter verifies a supplied distribution manifest against exact archive bytes, but a checksum alone does not authenticate the manifest publisher. This addition defines an offline detached publisher statement binding the SHA-256 digest of exact manifest bytes and exact archive bytes, database identifier/schema/build timestamp, publisher identity, signer fingerprint, statement purpose, and issuance time.

The verifier checks a signature over canonical JSON, validates exact fields and purpose, enforces bounded age/future skew, and requires the signer fingerprint to map to the publisher identity in an independently provisioned pin map.

## Trust boundary

The signer-to-publisher mapping is an external trust input. It must be provisioned and protected independently of the statement and archive. The injected signature verifier must independently resolve the key, validate trust-root validity, and check current revocation evidence. Missing verifier inputs or trust evidence fail closed.

This proves only that a key independently pinned by the LKFM deployment signed a statement binding exact bytes and metadata. It does **not** establish that the key belongs to Anchore, that Anchore publishes this statement format, or that the statement is an upstream Grype signature. Do not label the upstream feed authenticated until an independently verified upstream identity/key chain is established. Tests use a deterministic stub and are not cryptographic qualification.

## Integration

Call the verifier with the exact manifest and archive bytes before admitting the snapshot to an authenticated scan-evidence pipeline. Retain its result with scan provenance. The existing vulnerability attestation must continue to bind the same archive digest to the assessment, scanner, artifact, and source revision; the publisher statement supplements rather than replaces that attestation.

No network access, download, archive extraction, key provisioning, scanner execution, kernel build/install, module load, boot, firmware operation, or host mutation is performed.
