# Linux Kernel Framework Manager (LKFM)

Linux Kernel Framework Manager (LKFM) is the coordination and policy layer for building, qualifying, selecting, packaging, and managing Linux kernel artifacts across supported distributions and hardware targets.

LKFM is being established as a monorepo that brings together three peer projects under one framework. **LKF, UKM, and LKM sit alongside one another; they are not interchangeable implementations and none replaces another.** Their source histories, package namespaces, notices, and independently maintained capabilities remain separately traceable.

- **Linux Kernel Framework (LKF)** — Linux source acquisition, configuration, patching, toolchain orchestration, Kbuild execution, and build artifacts.
- **Universal Kernel Manager (UKM)** — the independently maintained Python kernel-management application, including its CLI, optional Qt GUI, provider ecosystem, package backends, distro integration, and desktop workflows.
- **Linux Kernel Manager (LKM)** — the related kernel-management implementation whose recovered source history records a merge of LKF and UKM into LKM. LKM remains a distinct source/provenance lane until its relationship and parity with UKM are fully reconciled.

LKFM owns shared contracts, orchestration, policy, provenance, artifact qualification, lifecycle authorization, audit evidence, and stable integration APIs. The three peer projects supply their respective capabilities through explicit adapters.

LKFM is in its bootstrap and integration phase. Source projects remain independently traceable until exact revisions, file-level licenses, dependencies, behavior, and tests have been inventoried and migrated with provenance. UKM and LKM are not to be overwritten or treated as interchangeable.

## Architecture principles

1. LKF remains the owner of Linux source/build/Kbuild execution.
2. UKM and LKM remain separately traceable kernel-management implementations during migration; shared capabilities are exposed through explicit adapters and contracts.
3. LKFM owns cross-component orchestration, policy, qualification, provenance, lifecycle coordination, and stable APIs.
4. Legacy CLI/GUI entry points remain available through compatibility adapters until parity is demonstrated.
5. Build, inspect, plan, and dry-run operations are safe defaults. Mutating operations require explicit authorization and evidence.
6. Kernel artifacts are not installable/promotable until identity, source revision, configuration, toolchain, digest, signature/trust, test evidence, and target compatibility have been assessed.
7. A missing provider, failed probe, incomplete inventory, unknown license, or missing provenance must never be represented as a successful/complete result.
8. LinuxBoot, Ageless-derived profiles, xnulinux, AKG compute-kernel integration, and vendor kernel flavours are optional, independently qualified integrations—not assumptions about universal hardware support.

## Repository map

- `docs/architecture.md` — system boundaries, responsibilities, and data flow.
- `docs/architecture/component-topology.md` — explicit peer-project topology and integration rules for LKF, UKM, and LKM.
- `docs/migration/source-inventory.md` — source audit, migration sequence, and unresolved provenance/licensing findings.
- `manifests/components.json` — canonical component registry and source revision anchors.
- `schemas/lkfm/component-registry.schema.json` — registry contract.
- `schemas/lkfm/kernel-artifact.schema.json` — artifact provenance and qualification contract; qualified artifacts require passed security review, successful build evidence, and verified signature identity/evidence.
- `schemas/lkfm/provider-inventory-result.schema.json` — fail-closed provider inventory and structured error contract.
- `schemas/lkfm/signature-trust-decision.schema.json` — auditable, fail-closed signature trust decision contract; evidence only, not a cryptographic verifier or install authorization.
- `lkfm/trust.py` — offline policy evaluator around injected signature-verification and revocation providers.
- `lkfm/verifiers/ed25519.py` — Ed25519 detached-envelope verifier with injected evidence and public-key resolvers.
- `schemas/lkfm/signature-evidence-envelope.schema.json` — versioned Ed25519 signature-envelope contract.
- `schemas/lkfm/trust-root-record.schema.json` and `lkfm/trust_roots.py` — public trust-root lifecycle and fail-closed revocation-freshness adapter.
- `docs/security/signature-trust-evaluator.md` — evaluator policy rules and security boundaries.\n- `lkfm/qualification.py` and `schemas/lkfm/artifact-qualification-decision.schema.json` — central fail-closed evidence aggregation; a qualified decision never grants lifecycle authorization.\n- `docs/security/artifact-qualification.md` — qualification policy inputs, decision semantics and safety boundaries.\n- `lkfm/consumers.py` and `schemas/lkfm/consumer-artifact-handoff.schema.json` — metadata-only BDFS and KPort consumers of qualified LKFM artifacts.\n- `docs/integrations/bdfs-kport-consumers.md` — consumer provenance and deployment boundaries.\n- `manifests/provider-fixture-pins.json` and `schemas/lkfm/provider-fixture-pins.schema.json` — exact LKF/UKM/recovered-LKM source pins for offline adapter fixtures only.\n- `docs/migration/provider-fixture-pins.md` — pin provenance and live qualification blockers.
- `lkfm/trust.py` — offline policy evaluator around injected signature-verification and revocation providers.
- `docs/security/signature-trust-evaluator.md` — evaluator policy rules and security boundaries.
- `lkfm/adapters/lkf.py` — allowlisted `lkf.sh remix --dry-run` planner; no build or install execution.
- `lkfm/adapters/ukm.py` and `lkfm/adapters/lkm.py` — injected, read-only inventory adapters preserving peer provenance.
- `tests/test_contract_schemas.py`, `tests/test_lkf_adapter.py`, `tests/test_ukm_adapter.py`, and `tests/test_lkm_adapter.py` — schema, adapter, and fail-closed behavior tests.

## Source repositories

- [LKF](https://github.com/Interested-Deving-1896/lkf)
- [UKM](https://github.com/Interested-Deving-1896/ukm)
- [LKM](https://github.com/Interested-Deving-1896/lkm)
- [Btrfs DwarFS Framework (BDFS)](https://github.com/Interested-Deving-1896/btrfs-dwarfs-framework)
- [KPort](https://github.com/Interested-Deving-1896/KPort)
- [Fork Sync All (FSA)](https://github.com/Interested-Deving-1896/fork-sync-all)

## Licensing and provenance

LKF, UKM, and LKM have distinct source histories and licensing evidence. LKF's root `LICENSE` contains GPL-2.0 text, while later FSA template metadata declares GPL-3.0-only. UKM's `pyproject.toml` declares GPL-3.0-or-later and its root `LICENSE` contains the GPLv3 text. LKM's original root license and source-bearing branch metadata indicate GPL-3.0-or-later, while later FSA template metadata declares GPL-3.0-only. These facts do not replace per-file provenance and rights review.

**This repository intentionally does not declare a single top-level license yet.** Each migrated component and file must retain its original copyright, license, notices, and source provenance. No relicensing is implied by monorepo integration.

See [the source inventory and migration notes](docs/migration/source-inventory.md) before importing or redistributing source.

## Safety boundary

LKFM development and CI must not implicitly install or load host kernels/modules, change bootloader or EFI/NVRAM settings, flash firmware/ROM, reboot, or invoke kexec. Such operations remain out of scope for automated development and require separate, explicit authorization plus disposable-target qualification.

## Project status

- [x] LKFM repository bootstrapped.
- [x] Initial architecture, source anchors, component registry and artifact contract drafted.
- [ ] LKF/UKM/LKM file-level license and dependency audit completed.
- [ ] LKF/UKM/LKM history-preserving source migration completed.
- [x] Offline LKF/UKM/LKM adapter contract fixtures and exact source-pin manifest recorded.\n- [ ] Live disposable-source provider qualification and API/provider/backend parity tests completed.
- [x] Initial central artifact qualification evidence aggregator and decision contract implemented (offline policy evaluation only).\n- [ ] LKFM runtime, CLI, and component registry implemented.
- [x] Initial metadata-only BDFS and KPort qualified-artifact consumer contracts implemented.\n- [ ] Live BDFS and KPort transfer/deployment adapters independently implemented and qualified.
- [ ] Optional kernel/profile integrations qualified per target.
