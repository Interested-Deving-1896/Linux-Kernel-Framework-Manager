---
name: kernel-content-review
description: Review kernel source pins, version metadata, patches, configuration fragments, architecture mappings, and proposed content publication plans.
---

# Kernel Content Review

## Inputs to bind

- Repository and immutable source commit/tag; verify tag provenance rather than trusting a tag name.
- Kernel version and source archive URL plus independently computed digest.
- Architecture identifier and Linux `ARCH`/cross-toolchain mapping.
- Configuration fragment digests and resolved configuration.
- Ordered patch series, each patch digest, origin, license/provenance, and application result.
- Build recipe, toolchain identity, environment/container image digest, and test evidence.
- Output artifact digests and qualification result.

## Review sequence

1. Confirm all inputs are explicit, typed, and internally consistent; reject placeholder/fallback versions.
2. Confirm architecture names are allowlisted and map to the expected kernel architecture/toolchain.
3. Review patch ordering, applicability, provenance, licensing, and any distro/flavour deltas.
4. Review config layering and report conflicts, unknown symbols, and unresolved options.
5. Compare the proposed content set with the current immutable baseline and identify additions/removals.
6. Produce a deterministic dry-run plan and machine-readable evidence summary.
7. Require human review before any write, mirror, release, or deployment action.

## FSA push-kernel-content workflow caution

The current FSA workflow invokes a script that uses a fixed workspace path, a legacy fallback kernel version, an environment token, and remote Git pushes. Treat it as a reference for content fields and architecture fan-out only. Do not dispatch it or reproduce its write behavior from this skill. A future safe publisher must validate source identity, reject unknown architectures and fallback versions, use least-privilege credentials, produce a plan first, and require a separately authorized approval for writes.

## Fail-closed rules

Missing digests, unresolved source identity, invalid architecture, ambiguous patch order, unknown license, incomplete test evidence, or stale metadata must produce blocked/indeterminate status—not a ready-to-publish signal. Never install or boot the resulting kernel.
