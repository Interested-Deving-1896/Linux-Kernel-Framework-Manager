# LKFM architecture

## Purpose and boundaries

LKFM coordinates kernel build providers, kernel inventory/providers, package backends, target profiles, artifact qualification, and lifecycle policy. It does not replace Linux Kbuild or make adjacent compute/foreign-kernel projects interchangeable with Linux OS kernels.

**Composition decision:** LKF, UKM and LKM are three peer projects within LKFM. They sit alongside one another under the framework, with separate source provenance and namespaces (`lkf`, `ukm`, `lkm`). LKFM owns the shared orchestration and policy layer; it does not absorb one peer into another. See [the component topology](component-topology.md).

| Component | Owns | Boundary |
|---|---|---|
| LKFM core | Contracts, orchestration, provenance, policy, qualification, lifecycle and audit trail | Never trust a tool merely because it is present |
| LKF | Linux source/build orchestration, configuration, patches, toolchains, Kbuild and build outputs | No implicit host installation |
| UKM | Independently maintained Python kernel-management application: CLI, optional Qt GUI, providers, distro/package backends, desktop workflows | Preserve UKM namespace and behavior through migration; no automatic privileged operations |
| LKM | Related kernel-management implementation, provider/backend abstractions and compatibility surface | Keep distinct from UKM until lineage, overlap and parity are established |
| BDFS | Rootfs, storage, image/deployment integration, hardware/firmware evidence | Does not own Kbuild or LKFM policy |
| KPort | Target profiles, toolchain/package/initrd qualification, architecture/hardware evidence | Do not infer hardware support from package presence |
| FSA | Cross-repository orchestration, project automation, provider adapters and evidence transport | No kernel policy or privileged host execution |

## Logical flow

1. Discover sources, build providers, installed kernels, package providers and target capabilities.
2. Normalize results into versioned LKFM contracts while retaining provider-specific evidence.
3. Plan source, configuration, patches, toolchain, build, packaging and target qualification.
4. Build through LKF or a separately qualified provider. LKF remains Kbuild owner for the LKF path.
5. Assess artifact identity, source commit, config digest, toolchain, dependency closure, digest, signature/trust, test results, security status and target compatibility. The artifact contract rejects the qualified state unless build results pass, at least one qualification check is recorded, security review passes, and a verified signature identity/evidence URI is present.
6. Promote only when all required gates pass. Missing or contradictory evidence fails closed.
7. Operate through explicit lifecycle actions; inspect/plan/dry-run are defaults.

## Artifact signature trust decisions

The `signature-trust-decision.schema.json` contract records the named trust policy and version, evaluation timestamp and verifier, artifact digest, signature-evidence URI, signer identity and key fingerprint, signature validity, digest binding, identity trust, revocation status, and a human-readable reason. A `verified` decision is structurally impossible unless signature validity, artifact-digest match, trusted identity, and a `good` revocation result are all asserted. Rejected and indeterminate decisions require an explanation.

This schema validates the shape and consistency of a trust-evaluation record; it does not perform cryptographic verification, fetch revocation data, define the policy's trust roots or algorithm allowlist, or authorize artifact promotion/installation. Those remain runtime responsibilities and must fail closed when evidence is missing, stale, unverifiable, or contradictory.

The initial offline evaluator is implemented in `lkfm/trust.py`. It enforces algorithm and signer/key allowlists, compares verifier-reported signed digest to the requested artifact digest, and returns `indeterminate` when verification or revocation evidence is incomplete. Cryptographic verification and revocation lookup remain injected dependencies. See [the evaluator security contract](security/signature-trust-evaluator.md).

The initial offline evaluator is implemented in `lkfm/trust.py`. It enforces algorithm and signer/key allowlists, compares verifier-reported signed digest to the requested artifact digest, and returns `indeterminate` when verification or revocation evidence is incomplete. Cryptographic verification and revocation lookup remain injected dependencies. See [the evaluator security contract](security/signature-trust-evaluator.md).

## Initial contracts

- ComponentDescriptor: identity, source, revision, license evidence, capabilities, dependencies and lifecycle.
- KernelSource: upstream, exact commit/tag, patch set and source integrity.
- KernelBuildPlan: target, architecture, config, toolchain, flags and expected outputs.
- BuildEvidence: runner/toolchain identity, logs, exit status, build inputs and timestamps.
- KernelArtifact: package/image identity, digest, signature/trust, provenance and tests.
- TargetProfile: architecture, ABI, boot constraints, package formats, hardware evidence and support level.
- ProviderResult: provider identity, completeness, data, warnings and structured failures.
- LifecyclePlan: action, target, authorization, preconditions, dry-run result and rollback strategy.

Provider failures must remain visible. Inventory aggregation reports partial/incomplete state rather than swallowing exceptions and returning a success-shaped empty list. The initial UKM and recovered-LKM adapters are read-only, injected, and normalize to the shared provider-inventory schema; the LKM adapter enumerates providers individually because its aggregate list method suppresses failures. The LKF adapter is limited to an allowlisted remix dry-run command and never starts a build. None of these adapters exposes lifecycle mutations.

## Lifecycle and safety

Initial lifecycle: discovered → planned → built → assessed → qualified → staged → installed → active → retired. Installed and active are separate states; package presence does not prove that the running kernel is that package.

Allowed by default: inspect, inventory, validate, plan, isolated CI builds, artifact production and dry-run. Package installation/removal, module installation/loading, initramfs or boot-entry changes require explicit opt-in and target qualification.

Automated development must not flash firmware/ROM, write SPI, mutate EFI/NVRAM, bypass Secure Boot, change boot order, reboot or invoke kexec. Detect and protect the running kernel; never automatically remove or replace it.

## Migration strategy

1. Freeze exact source revisions; inventory file trees, licenses, notices, dependencies and entry points for LKF, UKM and LKM.
2. Preserve source history and record origin mapping before import.
3. Keep LKF, UKM and LKM as distinct packages/namespaces initially (`lkf`, `ukm`, `lkm`).
4. Establish a comparative capability matrix for UKM and LKM: providers, backends, CLI commands, GUI workflows, state formats, tests and side effects.
5. Adapt each implementation behind common LKFM provider/backend contracts without erasing project-specific behavior.
6. Build parity fixtures for CLI, GUI, providers, backends, profiles and build outputs.
7. Route all promotion/install paths through one LKFM assessment gate.
8. Introduce unified public APIs and CLI aliases only after measured parity and compatibility tests.
9. Retire old entry points only after documented migration criteria pass.

## Optional integration lanes

- Liqxanmod: vendor kernel-flavour aggregator; preferred profile with Liquorix/XanMod fallback only when exact source, patches, config, architecture and release evidence pass.
- LinuxBoot: optional firmware/boot-environment qualification for explicitly supported boards; not a Kbuild replacement or universal boot path.
- Ageless Linux: Debian-derived profile/conversion tooling; kernel lineage remains the selected Debian base unless an independent source line is evidenced.
- xnulinux: isolated hosted foreign-kernel runtime, not a Linux flavour; ARM64 is the documented starting target.
- AKG: optional compute-kernel compiler/provider boundary; not a Linux OS-kernel generator and not part of LKF Kbuild.
- USB2Shell: isolated recovery/diagnostic pathway; no automatic boot or firmware changes.

## BDFS and KPort

LKFM exports qualified kernel artifacts and evidence to BDFS. BDFS supplies rootfs/image/deployment context and hardware/firmware evidence. KPort supplies target/toolchain/package/initrd qualification. Neither may bypass LKFM's artifact assessment gate.

BDFS's embedded LKM and LkfBuildProvider remain operational until parity tests demonstrate that the LKFM adapters preserve behavior and safety. Include local-file, provider, last-build and package-backend paths. UKM and LKM adapters must converge on the same artifact qualification boundary while retaining distinct source provenance and compatibility surfaces.


## Vulnerability assessment and artifact qualification

A qualified kernel artifact must carry a complete vulnerability assessment bound
to its exact artifact digest and source revision. The assessment records the
scanner, advisory database and freshness, target, scan completion, and finding
dispositions. LKFM's policy evaluator fails closed on unresolved findings,
unapproved scanners, stale feeds, incomplete scans, or identity mismatches.
Evidence-backed mitigated/not-affected dispositions remain subject to independent
review. The gate and artifact binding do not themselves prove scanner/feed
authenticity or authorize installation.


## Central artifact qualification decision

The central `lkfm.qualification` evaluator aggregates exact source/artifact
identity, build provider and toolchain allowlists, target architecture/profile,
required qualification checks, passed security review, verified signature
trust binding, and the vulnerability assessment gate into a single
`qualified`, `blocked`, or `indeterminate` evidence decision. It rechecks the
assessment content fingerprint and artifact/source binding before evaluating
scanner allowlists, finding dispositions, and advisory/assessment freshness.

Missing or incomplete evidence remains indeterminate; explicit policy
violations, failed build/security review, invalid trust assertions, identity
mismatches, and unresolved vulnerabilities block qualification. The evaluator
does not mutate the artifact or lifecycle fields and always returns
`lifecycle_authorized: false`. It is not a replacement for cryptographic
signature verification, authenticated scanner/advisory feeds, hardware
qualification, or a separately authorized lifecycle controller.


## BDFS and KPort consumer boundary

`lkfm.consumers` provides metadata-only BDFS and KPort adapters. Each requires a
version-1 qualified decision with no reasons, exact artifact ID/digest/source
revision binding, a versioned consumer policy, and an allowed target architecture.
KPort additionally requires a target profile ID. The resulting handoff retains
artifact and qualification provenance while explicitly setting
`transfer_performed: false` and `lifecycle_authorized: false`.

These contracts are not live artifact transport, image assembly, deployment, or
installation integrations. BDFS and KPort must independently validate the
handoff and may not bypass LKFM's central qualification decision.
