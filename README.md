# Linux Kernel Framework Manager (LKFM)

Linux Kernel Framework Manager (LKFM) is the coordination and policy layer for building, qualifying, selecting, packaging, and managing Linux kernel artifacts across supported distributions and hardware targets.

LKFM is being established as a monorepo that brings together the capabilities of:

- **Linux Kernel Framework (LKF)** — kernel source acquisition, configuration, patching, toolchain orchestration, Kbuild execution, and build artifacts.
- **Linux Kernel Manager (LKM)** — kernel inventory, selection, provider abstractions, package backends, CLI/GUI management, and lifecycle operations.

This repository is in its bootstrap and integration phase. The source projects remain authoritative implementations until their revisions, file-level licenses, dependencies, behavior, and tests have been inventoried and migrated with provenance.

## Architecture principles

1. LKF remains the owner of Linux kernel source/build/Kbuild execution.
2. LKFM owns cross-component orchestration, policy, qualification, provenance, lifecycle coordination, and stable APIs.
3. LKM capabilities are migrated behind explicit provider and backend contracts; legacy entry points remain available through compatibility adapters until parity is demonstrated.
4. Build, inspect, plan, and dry-run operations are safe defaults. Mutating operations require explicit authorization and evidence.
5. Kernel artifacts are not installable/promotable until identity, source revision, configuration, toolchain, digest, signature/trust, test evidence, and target compatibility have been assessed.
6. A missing provider, failed probe, incomplete inventory, unknown license, or missing provenance must never be represented as a successful/complete result.
7. LinuxBoot, Ageless-derived profiles, xnulinux, AKG compute-kernel integration, and vendor kernel flavours are optional, independently qualified integrations—not assumptions about universal hardware support.

## Repository map

- `docs/architecture.md` — system boundaries, responsibilities, and data flow.
- `docs/migration/source-inventory.md` — source audit, migration sequence, and unresolved provenance/licensing findings.
- `manifests/components.json` — canonical component registry and source revision anchors.
- `schemas/lkfm/component-registry.schema.json` — registry contract.
- `schemas/lkfm/kernel-artifact.schema.json` — artifact provenance and qualification contract.
- `tests/test_contract_schemas.py` — schema and fail-closed policy tests.

## Source repositories

- [LKF](https://github.com/Interested-Deving-1896/lkf)
- [LKM](https://github.com/Interested-Deving-1896/lkm)
- [Btrfs DwarFS Framework (BDFS)](https://github.com/Interested-Deving-1896/btrfs-dwarfs-framework)
- [KPort](https://github.com/Interested-Deving-1896/KPort)
- [Fork Sync All (FSA)](https://github.com/Interested-Deving-1896/fork-sync-all)

## Licensing and provenance

LKF and LKM currently carry conflicting licensing declarations that require file-level review. LKF's root `LICENSE` contains GPL-2.0 text, while its REUSE metadata and `LICENSES/` also declare GPL-3.0-only. LKM declares GPL-3.0-or-later in `pyproject.toml`, while its REUSE metadata declares GPL-3.0-only.

**This repository intentionally does not declare a single top-level license yet.** Each migrated component and file must retain its original copyright, license, notices, and source provenance. No relicensing is implied by monorepo integration.

See [the source inventory and migration notes](docs/migration/source-inventory.md) before importing or redistributing source.

## Safety boundary

LKFM development and CI must not implicitly install or load host kernels/modules, change bootloader or EFI/NVRAM settings, flash firmware/ROM, reboot, or invoke kexec. Such operations remain out of scope for automated development and require separate, explicit authorization plus disposable-target qualification.

## Project status

- [x] LKFM repository bootstrapped.
- [x] Initial architecture, source anchors, component registry and artifact contract drafted.
- [ ] LKF/LKM file-level license and dependency audit completed.
- [ ] LKF/LKM history-preserving source migration completed.
- [ ] API/provider/backend parity tests completed.
- [ ] LKFM runtime, CLI, and component registry implemented.
- [ ] BDFS and KPort adapters implemented and qualified.
- [ ] Optional kernel/profile integrations qualified per target.
