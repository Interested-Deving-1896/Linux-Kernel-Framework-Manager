# Offline Grype process supervisor

```python
from lkfm.providers.grype_supervisor import run_grype_offline

result = run_grype_offline(
    "/opt/lkfm/bin/grype",
    "/srv/lkfm/readonly-kernel-root",
    "/srv/lkfm/grype-db-cache",
    timeout_seconds=300,
)
report_bytes = result["report_bytes"]
scan_completed = result["scan_completed"]
scanner_executable_sha256 = result["scanner_executable_sha256"]
```

`lkfm.providers.grype_supervisor.run_grype_offline` is a process boundary, not a sandbox implementation. It requires absolute paths to a regular Grype executable, an existing target directory, and a pre-populated database cache. It launches Grype without a shell, uses an isolated temporary working directory and config home, discards inherited credentials/proxy/Grype settings, disables automatic database and application update checks, enforces a bounded timeout, and accepts only exit code zero plus a non-empty UTF-8 JSON report with a Grype descriptor.

The supervisor computes SHA-256 over the executable bytes immediately before and after the process. It rejects a changed or unavailable executable and returns the observed value as `scanner_executable_sha256`. The pipeline carries this value into its execution record. This detects ordinary on-disk changes during the run and makes the exact observed bytes auditable; it does **not** authenticate the publisher, prove that the executable was not substituted and restored during execution, or establish an independently trusted release pin. A future attestation revision must bind this digest to the signed scanner provenance.

The returned `report_bytes` are the exact bytes written by Grype. Pass those bytes to `normalize_grype_report` and then to `evaluate_grype_evidence_pipeline`; the supervisor's `scan_completed` flag is derived only after a successful process exit and report validation.

## Required deployment controls

The caller must run this process inside a disposable, least-privilege VM or container with read-only target and database mounts, no network interface or egress policy, resource limits, and a pinned/verified Grype executable. The module itself does **not** enforce namespaces, seccomp, cgroups, container isolation, read-only mounts, or network denial; it reports `sandbox_enforced: false` to make that limitation explicit.

The database cache must be prepared from the exact archive bytes already verified by `verify_grype_database_archive` and authenticated through LKFM's trusted attestation path. Grype's `db import` command is intentionally not invoked here: database import/extraction is a separate controlled preparation step. The supervisor does not download Grype, fetch feeds, import/extract archives, select trust roots, verify signatures, evaluate vulnerability policy, or perform kernel lifecycle operations.

A valid scanner report is not authenticated evidence by itself. Preserve the exact report bytes, archive bytes, manifest bytes, scanner binary digest/version, source/artifact/target identity, and signed attestation as one assessment record. `scan_completed` proves process completion only; it does not prove scan coverage or that the target was the intended artifact.


## Signed executable-digest binding

The supervisor returns `scanner_executable_sha256`, computed from the executable bytes
immediately before and after process execution. The authenticated vulnerability
attestation schema supports version 2, which includes this value in the canonical
signed payload. The supervisor-backed `run_grype_evidence_pipeline` passes its
observed digest directly into the authenticated-evidence evaluator; callers cannot
substitute a separate digest argument on this path.

A supervisor-backed run therefore requires a version-2 attestation whose
`scanner_executable_sha256` exactly matches the supervisor observation. A missing
or legacy version-1 attestation is indeterminate; a mismatch is denied. Version-1
attestations remain supported by the lower-level evidence API only when no
supervisor-observed executable digest is supplied, preserving existing offline
non-supervisor integrations.

The digest is a byte fingerprint, not proof of publisher identity, release
authenticity, trusted version pinning, or protection against substitution followed
by restoration. Independent release provenance verification and OS sandbox
qualification remain separate prerequisites.
