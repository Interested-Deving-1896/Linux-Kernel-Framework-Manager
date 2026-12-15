# Isolated Grype runner acceptance criteria

This document defines the release gate for moving from the deterministic subprocess
fixtures in LKFM PRs #18-#21 to a real Grype scan of a disposable kernel artifact.
Passing the current unit/integration suite is not equivalent to passing this gate.

## 1. Immutable scanner identity

- Pin an exact Grype release and platform-specific executable SHA-256 digest.
- Verify the executable digest before launch from an independently trusted release
  provenance/signature source.
- Record the Grype version, executable digest, platform, and verification evidence.
- Extend the authenticated vulnerability attestation schema to bind the scanner
  executable digest. The current attestation binds scanner ID/version but does not
  bind the executable bytes; production authorization must remain blocked until
  this gap is closed.

## 2. Database provenance and offline import

- Obtain the exact Grype v6 database archive and distribution manifest.
- Verify archive bytes against the manifest checksum.
- Authenticate the manifest publisher/signing identity independently. A checksum
  only proves consistency with the supplied manifest; it does not authenticate
  who published that manifest.
- Bind exact archive bytes, manifest bytes, schema version, build timestamp, and
  publisher identity into trusted evidence.
- Import the exact verified archive into a fresh isolated cache using the pinned
  Grype version's supported local database-import command.
- Disable database auto-update and application update checks; deny network egress
  at the VM/container boundary, not merely through environment variables.
- Verify the imported cache reports the same schema/build identity as the archive.

## 3. Disposable execution boundary

- Use an ephemeral VM or container with no host kernel-management privileges.
- Mount the kernel artifact/root tree read-only and the verified DB cache read-only.
- Provide no network interface/egress, credentials, host sockets, device access,
  package-manager capabilities, or writable host paths.
- Apply CPU, memory, process-count, disk, and wall-clock limits.
- Pin the runner image and record its immutable digest.
- Destroy the runner after collecting the exact report and execution metadata.
- Keep the LKFM process supervisor's `sandbox_enforced: false` marker until an
  independently verified launcher proves these external controls.

## 4. Artifact identity and scan coverage

- Compute SHA-256 from the exact kernel artifact bytes before staging.
- Record the source repository/revision, build configuration, architecture,
  kernel release, artifact digest, and exact read-only scan root.
- Prove that the scan root is derived from the artifact with a reproducible,
  audited extraction/materialization step; do not substitute an arbitrary host
  directory or a different unpacked tree.
- Record scanner exit code, timeout, report digest, DB archive digest, and
  supervisor completion signal.
- Treat incomplete, timed-out, malformed, or non-zero-exit scans as indeterminate.
- Review Grype coverage limitations for kernel packages, modules, firmware, and
  non-package files. A clean report is not proof of complete vulnerability
  coverage.

## 5. End-to-end acceptance run

A production-like qualification run must use a disposable, non-production kernel
artifact and a real pinned Grype binary. It must demonstrate:

1. Independent scanner binary verification.
2. Authenticated manifest publisher and exact DB archive verification.
3. Offline local DB import and cache identity check.
4. Read-only artifact scan with network denied at the sandbox boundary.
5. Exact report parsing and report/database binding.
6. Attestation binding the scanner binary, report, DB, artifact, source, and target.
7. Trusted Ed25519 signature and fresh revocation verification.
8. Final vulnerability policy decision and durable evidence retention.
9. Reproduction of the same decision from retained immutable evidence.

The run must include negative cases for scanner tampering, DB substitution,
manifest publisher mismatch, network attempt, artifact substitution, report
tampering, stale/revoked key, timeout, non-zero exit, and unresolved findings.

## Current status

The code and tests in PR #21 connect a supervised subprocess to the authenticated
evidence/policy pipeline using local test stubs. No real Grype binary has been run
against a kernel artifact, no production DB publisher has been authenticated, no
production trust root has been enrolled, and no sandbox launcher has been qualified.
Keep all lifecycle authorization false until every acceptance gate above is met.
