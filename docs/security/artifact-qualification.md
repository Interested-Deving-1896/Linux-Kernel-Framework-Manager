# Central artifact qualification

`lkfm.qualification.evaluate_kernel_artifact_qualification` composes existing
LKFM evidence into one deterministic decision. The policy must identify its
version, allowlisted build providers/toolchains/architectures, required test and
qualification checks, and a versioned vulnerability policy.

The evaluator checks:
- exact source revision and artifact SHA-256 identity;
- successful build, configuration digest, approved provider and toolchain;
- target architecture and optional required profile identity;
- required qualification checks and passed security review;
- a verified signature decision bound to the same artifact digest, signer,
  evidence URI, trusted identity and good revocation status;
- an assessment fingerprint bound to the exact assessment contents, artifact
  digest and source revision, then re-runs the existing freshness/scanner/finding
  policy gate.

Decisions are `qualified`, `blocked`, or `indeterminate`. Missing, malformed,
stale or incomplete evidence is indeterminate. Explicit failures, policy
violations, digest/revision mismatches, invalid signature assertions and
unresolved vulnerabilities are blocked.

This is an evidence aggregator, not a second cryptographic verifier: signature
cryptography and trust-root resolution remain the responsibility of the
independently qualified verifier/resolver. Likewise, normalized scanner
evidence does not prove the scanner or advisory feed is authentic.

**A qualified result is not lifecycle authorization.** The returned record
always sets `lifecycle_authorized: false`. It does not stage, install, remove,
load modules, alter initramfs/boot entries, write EFI/NVRAM, flash firmware,
reboot, or activate a kernel. Any future lifecycle controller must independently
consume and validate this decision plus a separately scoped authorization.
