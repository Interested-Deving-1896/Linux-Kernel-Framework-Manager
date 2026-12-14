# Grype database snapshot verification

The Grype database provider validates a supplied Grype v6 distribution manifest and the exact database archive bytes without downloading or extracting the archive.

## Checks

- Requires the v6 distribution metadata fields schemaVersion, built, checksum, and url.
- Requires a positive integer schema version, timezone-aware build timestamp, lowercase SHA-256 checksum, and HTTPS archive URL.
- Rejects an explicitly inactive or deprecated distribution.
- Computes SHA-256 over the exact archive bytes and compares it with the manifest checksum.
- Cross-checks the Grype JSON report descriptor's schemaVersion and built timestamp against the verified archive metadata.
- Returns digests for the exact archive, manifest, and scanner report so callers can retain them in audit evidence.

## Authentication boundary

A checksum match proves that the supplied archive bytes match the supplied manifest's checksum. It does not prove who published the manifest or archive. The manifest is not treated as an authenticated trust statement. LKFM's authenticated vulnerability evidence flow must still sign and verify an attestation binding the exact archive bytes, normalized assessment, scanner identity, artifact digest, and source revision to an independently trusted Ed25519 key and current revocation state.

The caller must pass the exact archive bytes as the advisory database snapshot to the authenticated evidence evaluator. Do not substitute only the manifest or a URL. No network access, download, archive extraction, scanner execution, key management, or kernel lifecycle operation is performed.
