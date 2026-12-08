# LKF/LKM source inventory and migration record

## Snapshot anchors

Inspected on 2026-12-05. Recheck upstream before import.

| Source | Default-branch commit | File count | Main implementation |
|---|---|---:|---|
| Interested-Deving-1896/lkf | 32ba13d34590582aaa19fccbfa3679a88e8179d4 | 274 | Shell: lkf.sh, core/, config/, profiles/, patches/, tests/, tools/ |
| Interested-Deving-1896/lkm | 5fd1cabbd602d9bcc7323ba3aa237a145b93666a | 201 | Python CLI/optional GUI, provider/backend architecture, pyproject.toml and tests |

These tree counts do not prove every file is first-party or safe to import. Git history, submodules, generated assets, vendored code, workflow permissions and dependency licenses still require review.

## LKF inventory

LKF's README identifies lkf.sh as its primary entry point. The Makefile provides install/uninstall, optional tool builds, tests, lint and cleanup. Core modules cover build, config, detect, toolchain, Kbuild, patch/profile/remix, DKMS, debug, extraction, image and initrd. Tests cover detection, configuration, integration, Kbuild, installation, profiles, toolchain, image/initrd and related operations.

LKF remains the authoritative Linux source/configuration/Kbuild provider. Optional third-party helper tools must not be treated as trusted first-party code without provenance and license checks.

## LKM inventory

LKM's README describes a Python 3.11+ package with CLI and optional Qt GUI. pyproject.toml declares lkm and lkm-gui entry points, runtime dependencies docopt-ng and requests, and optional PySide6/PyQt6 GUI dependencies. Tests include backend, kernel-version, LKF bridge, local-file provider and system-detection coverage.

**Critical completeness finding:** the inspected GitHub default-branch tree contains no top-level lkm/ Python package directory and no importable lkm package modules, despite pyproject.toml declaring packages = ["lkm"] and the tests referring to lkm.*. The tree contains only six Python test files plus maintenance scripts and one vendored documentation script. This snapshot is therefore not a self-contained installable LKM package as declared. Do not assume the missing package code is represented by the tests or packaging files. pyproject.toml points to https://gitlab.com/OSPF1896/lkm, which the connected GitLab project lookup did not resolve. I also checked the visible OpenOS-Project-OSP/lkm GitHub mirror and GitLab project openos-project/linux-kernel_filesystem_deving/lkm (project 81413202); their inspected trees likewise do not contain the declared lkm/ Python package. These mirrors/forks are not a verified replacement for the missing canonical source.

Existing provider/backend behavior is the compatibility baseline. In BDFS, KernelManager, LkfBuildProvider, LocalFileProvider, local package installation and last-build installation must be routed through a common LKFM assessment gate before production promotion.

## Licensing blocker — do not flatten or relicense

The source repositories contain conflicting declarations requiring file-by-file resolution:

- LKF root LICENSE contains GNU GPL version 2 text. Its LICENSES/ directory also contains GPL-3.0-only material, while .reuse/dep5 currently describes the tree as GPL-3.0-only and identifies upstream as fork-sync-all. This conflicts with the root license and project identity.
- LKM pyproject.toml declares GPL-3.0-or-later; its root LICENSE is GPL version 3 text and LICENSES/GPL-3.0-only.txt is present. Its .reuse/dep5 also identifies upstream as fork-sync-all and declares GPL-3.0-only. Exact grants need confirmation per file.

No repository-wide LKFM license is set. Before source transfer, create a per-path license/provenance inventory and resolve contradictory metadata with the rights holder/upstream record. Preserve copyright headers, NOTICE files, SPDX tags, REUSE metadata and third-party license texts. Do not infer that all LKF files share the root license or that all LKM files share one declaration.

## Migration blockers and controls

1. History/provenance: preserve history and record imported commit mapping and file-level origins.
2. License reconciliation: complete file-level review before source transfer or redistribution.
3. Dependency audit: enumerate Python, shell, C, Nix, package, vendored and submodule dependencies, including transitive licenses and pinned revisions.
4. Workflow audit: do not copy source automation wholesale. Review permissions, secrets, schedules, mirror destinations, token names and side effects. Omit or disable cross-repository mutation workflows until redesigned for LKFM.
5. Behavior parity: run source tests and build parity fixtures in isolated CI; compare CLI, GUI, providers, package backends, profiles, outputs and error semantics.
6. Failure transparency: provider exceptions must become structured partial/incomplete inventory results, not be swallowed.
7. Unified promotion gate: local-file, provider, last-build and remote artifact installs must share provenance/security/target qualification.
8. Compatibility: retain old import paths and CLI aliases until documented migration and parity criteria pass.

## Initial migration order

- [x] Confirm target repository, visibility, default branch and write permission.
- [x] Record LKF/LKM commit anchors, file counts, top-level layout and key metadata.
- [ ] Resolve file-level license contradictions and dependency provenance.
- [ ] Complete workflow/submodule/vendor/security review.
- [ ] Import LKF and LKM histories into isolated namespaces.
- [ ] Establish Python/shell test runners and parity fixtures.
- [ ] Implement LKFM contracts, adapters and fail-closed promotion.
- [ ] Implement BDFS and KPort adapters after core parity.
- [ ] Qualify optional integrations independently by target.

## Operational boundary

This inventory is read-only. No source repositories were modified, no source import was performed, no workflows were dispatched, and no host kernel, module, bootloader, EFI/NVRAM, firmware or production system was changed.


## Expanded LKM branch audit (2026-12-08)

The LKM completeness check was extended beyond the default branch. The repository currently exposes these nine branches: `main`, `deps/update-infra-2026-05-11`, `deps/update-infra-2026-05-18`, `feat/aqce-offline-foundation`, `feat/flatpak-appimage`, `feat/flatpak-real-hashes`, `integration/lkf-lkm-kernel-assurance`, and two `upstream-commits/OpenOS-Project-OSP/lkm/*` snapshot branches dated 2026-07-02 and 2026-08-12.

Recursive tree inspection of the default branch and all four non-default feature/integration/upstream branch heads found no `lkm/` Python package directory and no importable `lkm.*` modules. The default branch's `pkg/` directory contains distribution packaging metadata/build recipes (AppImage, AUR, Debian, Flatpak and RPM), not the declared Python runtime package. The integration branch also contains tests importing the absent package; it does not restore the implementation. The upstream snapshot branches inspected likewise contain no Python package implementation. This makes the missing-package finding branch-wide for all currently exposed branches inspected, not merely a default-branch omission.

The current default branch contains 201 Git blobs (plus 32 tree entries), matching the earlier 201-file inventory count. The LKF default branch contains 274 blobs (plus 39 tree entries). These are Git tree blob counts, not a claim that every blob is source code.

No alternate branch was promoted or substituted as canonical. The declared GitLab repository URL remains unresolved through the available GitHub-only inspection path; canonical LKM source provenance is still unverified. Source import remains blocked.
