# Kernel content and agent-skill integration

## Goal

LKFM is the policy and evidence authority for kernel source/content intake, review, build qualification, and downstream consumption. Liqxanmod, Liquorix-unified-kernel, and Xanmod-unified-kernel remain distinct kernel-flavour build/packaging consumers. FSA can transport approved content and evidence, but it does not own kernel qualification policy.

## Inputs from FSA

The FSA `push-kernel-content.yml` workflow and `scripts/push-kernel-content.sh` establish a useful content model: a kernel version/source pin, `READY` marker, architecture-specific configuration, ordered patches, and README metadata. The workflow fans out to Debian architecture base repositories.

The current implementation is not a safe publisher contract to adopt unchanged:

- It uses a fixed `/workspaces/linux-kernel` checkout path.
- It falls back to `v6.9` when source version discovery fails, which can silently produce stale metadata.
- It accepts architecture arguments without an explicit allowlist in the script.
- It uses a write-capable token and pushes to remotes.
- It marks content ready without binding a source archive digest, config/patch digests, toolchain, build result, or qualification evidence.
- A populated destination is skipped based on remote HEAD existence; that is not content reconciliation or provenance verification.

Therefore LKFM adopts the content fields and fan-out concept, not the current write implementation or its implicit readiness semantics.

## Target content contract

Every proposed content set should identify:

- schema and contract version;
- upstream project/flavour and immutable source commit/tag;
- verified source archive URL and SHA-256;
- kernel version and supported architecture set;
- per-architecture kernel `ARCH`, cross-toolchain and configuration digest;
- ordered patch list with per-patch digest, origin, license/provenance, and application status;
- build recipe and toolchain/container image identity;
- build/test results and artifact digests;
- qualification state, reviewer, and evidence references.

A human-reviewed content manifest—not the presence of a `READY` file alone—must govern downstream eligibility. Unknown or incomplete fields remain blocked/indeterminate.

## Agent skills

The `agents/` tree adapts the five skills described in the Linux 7.5 submission: `find-fixes`, `stable-tag`, `find-siblings`, `commit-message`, and `writing-kunit-tests`. LKFM adds `kernel-content-review` for source/config/patch/provenance review. Skills provide task guidance; they do not grant permissions.

## Responsibilities

- **LKFM:** source identity, policy, provenance, qualification, evidence schema, lifecycle safety, and final eligibility decision.
- **Liqxanmod:** hybrid flavour composition and its own patch/config/build behavior; must expose exact inputs and outputs.
- **Liquorix-unified-kernel:** Liquorix build/packaging behavior; must expose exact inputs and outputs.
- **Xanmod-unified-kernel:** XanMod build/packaging behavior; must expose exact inputs and outputs.
- **FSA:** optional transport/orchestration after approval; no implicit authority to qualify, publish, mirror, or install.

## Safe rollout

1. Land documentation and inspect-only skills.
2. Add schema validation and deterministic dry-run planning.
3. Add read-only adapters that ingest each flavour's manifests and report drift.
4. Add isolated build/test qualification with exact toolchain and artifact identities.
5. Add a separate publisher only after security review, least-privilege credential design, idempotency, destination ownership checks, and explicit approval gates.

No stage may install/load kernels or modules, alter bootloader/EFI/NVRAM, flash firmware, reboot, or invoke kexec.
