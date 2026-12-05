# LKFM architecture

## Purpose and boundaries

LKFM coordinates kernel build providers, kernel inventory/providers, package backends, target profiles, artifact qualification, and lifecycle policy. It does not replace Linux Kbuild or make adjacent compute/foreign-kernel projects interchangeable with Linux OS kernels.

| Component | Owns | Boundary |
|---|---|---|
| LKFM core | Contracts, orchestration, provenance, policy, qualification, lifecycle and audit trail | Never trust a tool merely because it is present |
| LKF | Linux source/build orchestration, configuration, patches, toolchains, Kbuild and build outputs | No implicit host installation |
| LKM | Kernel inventory, selection, provider discovery, package backends, CLI and optional GUI | Partial provider scan is not a complete inventory |
| BDFS | Rootfs, storage, image/deployment integration, hardware/firmware evidence | Does not own Kbuild or LKFM policy |
| KPort | Target profiles, toolchain/package/initrd qualification, architecture/hardware evidence | Do not infer hardware support from package presence |
| FSA | Cross-repository orchestration, project automation, provider adapters and evidence transport | No kernel policy or privileged host execution |

## Logical flow

1. Discover sources, build providers, installed kernels, package providers and target capabilities.
2. Normalize results into versioned LKFM contracts while retaining provider-specific evidence.
3. Plan source, configuration, patches, toolchain, build, packaging and target qualification.
4. Build through LKF or a separately qualified provider. LKF remains Kbuild owner for the LKF path.
5. Assess artifact identity, source commit, config digest, toolchain, dependency closure, digest, signature/trust, test results, security status and target compatibility.
6. Promote only when all required gates pass. Missing or contradictory evidence fails closed.
7. Operate through explicit lifecycle actions; inspect/plan/dry-run are defaults.

## Initial contracts

- ComponentDescriptor: identity, source, revision, license evidence, capabilities, dependencies and lifecycle.
- KernelSource: upstream, exact commit/tag, patch set and source integrity.
- KernelBuildPlan: target, architecture, config, toolchain, flags and expected outputs.
- BuildEvidence: runner/toolchain identity, logs, exit status, build inputs and timestamps.
- KernelArtifact: package/image identity, digest, signature/trust, provenance and tests.
- TargetProfile: architecture, ABI, boot constraints, package formats, hardware evidence and support level.
- ProviderResult: provider identity, completeness, data, warnings and structured failures.
- LifecyclePlan: action, target, authorization, preconditions, dry-run result and rollback strategy.

Provider failures must remain visible. Inventory aggregation reports partial/incomplete state rather than swallowing exceptions and returning a success-shaped empty list.

## Lifecycle and safety

Initial lifecycle: discovered → planned → built → assessed → qualified → staged → installed → active → retired. Installed and active are separate states; package presence does not prove that the running kernel is that package.

Allowed by default: inspect, inventory, validate, plan, isolated CI builds, artifact production and dry-run. Package installation/removal, module installation/loading, initramfs or boot-entry changes require explicit opt-in and target qualification.

Automated development must not flash firmware/ROM, write SPI, mutate EFI/NVRAM, bypass Secure Boot, change boot order, reboot or invoke kexec. Detect and protect the running kernel; never automatically remove or replace it.

## Migration strategy

1. Freeze exact source revisions; inventory file trees, licenses, notices, dependencies and entry points.
2. Preserve source history and origin mapping before import.
3. Keep LKF and LKM as distinct packages/namespaces initially.
4. Adapt current LKM providers/backends and LKF command interface.
5. Build parity fixtures for CLI, GUI, providers, backends, profiles and build outputs.
6. Route all promotion/install paths through one LKFM assessment gate.
7. Add stable public API and CLI after parity is measured.
8. Retire old entry points only after compatibility criteria pass.

## Optional integration lanes

- Liqxanmod: vendor kernel-flavour aggregator; preferred profile with Liquorix/XanMod fallback only when exact source, patches, config, architecture and release evidence pass.
- LinuxBoot: optional firmware/boot-environment qualification for explicitly supported boards; not a Kbuild replacement or universal boot path.
- Ageless Linux: Debian-derived profile/conversion tooling; kernel lineage remains the selected Debian base unless an independent source line is evidenced.
- xnulinux: isolated hosted foreign-kernel runtime, not a Linux flavour; ARM64 is the documented starting target.
- AKG: optional compute-kernel compiler/provider boundary; not a Linux OS-kernel generator and not part of LKF Kbuild.
- USB2Shell: isolated recovery/diagnostic pathway; no automatic boot or firmware changes.

## BDFS and KPort

LKFM exports qualified kernel artifacts and evidence to BDFS. BDFS supplies rootfs/image/deployment context and hardware/firmware evidence. KPort supplies target/toolchain/package/initrd qualification. Neither may bypass LKFM's artifact assessment gate.

BDFS's embedded LKM and LkfBuildProvider remain operational until parity tests demonstrate that the LKFM adapter preserves behavior and safety. Include local-file, provider, last-build and package-backend paths.
