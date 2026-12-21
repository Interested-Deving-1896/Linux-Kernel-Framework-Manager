# Linux 7.4 qualification plan

Tracking: #32; BDFS #287; Liqxanmod #54; Liquorix #39; XanMod #36 (all under Interested-Deving-1896).

## Provenance

Kernel.org lists 7.4 as mainline (2026-12-20) and publishes a tarball and detached signature. Earlier cached listings showed rc7. This is release discovery, not cryptographic verification. Record the verified upstream tag, commit, signer fingerprint, verification result, source digest and retrieval date before accepting a source pin. Do not substitute a release candidate or invent a digest.

## Ownership and sequence

1. LKFM coordinates the release record and qualification evidence; LKF owns source, configuration, patch and build execution. LKM provider integration remains gated on package provenance and restoration.
2. Inventory upstream changes and classify architecture, hardware and maturity. Initial Apple support is not a claim of end-user readiness. Track AMD display and platform changes, Snapdragon device trees, Btrfs and scheduler changes separately.
3. Liqxanmod coordinates lineage; Liquorix and XanMod independently assess patch applicability, config conflicts and packaging. Preserve downstream tuning and record dropped or superseded patches with rationale.
4. BDFS consumes the qualified record only after #32 and #160 gates. Do not create a competing profile contract.

## Evidence

For each source revision, flavour, target, toolchain and configuration record separate source verification, patch application, build, package, boot, runtime and performance results. Use not-run, unavailable, pass or fail with evidence and scope. Config presence is not hardware support. Distinguish native from emulated tests and host from target. Unknown or missing evidence must not pass.

## Boundaries

Use offline fixtures and disposable, explicitly authorized targets. No host installation, module loading, bootloader or firmware changes, reboot, kexec, provider writes, release, deployment or protected dispatch. Require independent review before merge. This document does not authorize execution or promotion.
