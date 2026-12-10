# LKFM component topology

## Decision

LKFM contains three peer source projects: **LKF**, **UKM**, and **LKM**. They sit alongside one another under the LKFM framework. None is a subproject or replacement for another, and LKFM does not collapse their histories or namespaces into a single implementation.

```text
Linux-Kernel-Framework-Manager (LKFM)
│
├── LKF  — Linux kernel source, configuration, toolchains and Kbuild
├── UKM  — kernel management application, CLI/GUI, providers and backends
└── LKM  — distinct kernel management implementation and compatibility surface
```

The diagram describes logical ownership and repository composition. It does not require the three codebases to be copied into LKFM in one commit, nor does it imply that their source licenses are interchangeable.

## Peer responsibilities

| Peer | Primary responsibility | Preserve during integration |
|---|---|---|
| LKF | Kernel source acquisition, configuration, patches, toolchains, Kbuild and build outputs | `lkf` namespace, shell entry points, build behavior, source history and notices |
| UKM | Kernel inventory/selection and management application, CLI, optional Qt GUI, providers, distro/package backends and desktop workflows | `ukm` namespace, CLI/GUI entry points, provider behavior, data models, source history and notices |
| LKM | Related kernel-management implementation, providers/backends and compatibility surface | `lkm` namespace, recovered source revision/history, entry points, behavior and notices |

LKFM itself owns shared contracts, orchestration, policy, provenance, artifact qualification, lifecycle authorization, audit evidence and stable integration APIs. It is the framework around the three peers, not a fourth implementation that silently absorbs their identities.

## Integration rules

1. Keep the three source trees and package namespaces distinct initially: `lkf/`, `ukm/`, and `lkm/`.
2. Record the exact imported source commit and per-file origin for every migrated file. Preserve upstream copyright, SPDX identifiers, license texts and notices.
3. Do not treat the historical LKM commit titled “merge lkf + ukm into lkm” as permission to discard current UKM or LKF. It is lineage evidence only.
4. Build separate adapters for UKM and LKM against shared LKFM provider, inventory, lifecycle and artifact contracts. LKF is integrated through a build-provider contract.
5. Normalize shared capabilities without erasing implementation-specific features. Where behavior differs, expose capability/version metadata and retain compatibility paths.
6. Compare CLI commands, GUI workflows, providers, backends, state formats, error semantics, tests and side effects before declaring parity or consolidating duplicate behavior.
7. Provider failures and partial inventories remain explicit. Every artifact promotion path uses the same fail-closed qualification gate.
8. Keep inspect, inventory, validate, plan, isolated build and dry-run safe by default. Do not run host package installs, module loading, bootloader/EFI/NVRAM writes, firmware flashing, reboot or kexec as part of migration or routine CI.

## External integration relationships

BDFS consumes qualified artifacts and supplies rootfs, storage, image/deployment and hardware evidence. KPort supplies target profiles and architecture/hardware/toolchain/package/initrd qualification. FSA may orchestrate repository workflows and transport evidence. These are integration partners around LKFM; they do not change the peer relationship among LKF, UKM and LKM or bypass LKFM's qualification policy.

## Current migration gate

The three projects are registered as separate LKFM components. Full source migration remains gated by per-file license/provenance review, dependency and workflow audit, history-preserving import, isolated test execution, adapter implementation and behavior parity. In particular, UKM and LKM are materially divergent and their source must not be merged by path or name alone. See [the source inventory](../migration/source-inventory.md), [UKM/LKM lineage comparison](../migration/ukm-lkm-lineage-comparison.md), and [UKM license/workflow audit](../migration/ukm-license-and-workflow-audit.md).
