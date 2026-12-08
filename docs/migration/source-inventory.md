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

**Critical completeness finding — corrected after branch-wide inspection:** the current LKM `main` branch has no `lkm/` Python package, although `pyproject.toml` still declares `packages = ["lkm"]` and entry points under `lkm.*`. However, the package implementation is recoverable from four exposed non-default branches: `deps/update-infra-2026-05-11` (head `1b1d1021dfc2ba12bcbfda06e672aa157417ded3`), `deps/update-infra-2026-05-18` (head `c03afdf959161063b06457efb63c034b8c573e94`), `feat/flatpak-appimage` (head `7ce4f854fcef7c8fc36a83e30f96932c1cb45e92`) and `feat/flatpak-real-hashes` (head `3015b7eedf872c51156699d3525962b23dc93d51`). All four contain the declared Python package, including CLI, GUI, core manager, distro backends and providers. The two dependency branches are the most recent inspected source-bearing candidates; they contain the merged LKM package and retain the GPL-3.0-or-later `pyproject.toml` declaration.

The other exposed branches inspected — `main`, `feat/aqce-offline-foundation`, `integration/lkf-lkm-kernel-assurance`, and the two `upstream-commits/OpenOS-Project-OSP/lkm/*` snapshots — do not contain `lkm/`. The current default branch's `pkg/` directory contains distribution packaging metadata/build recipes, not the Python runtime package.

History explains the discrepancy: LKM's `lkm/core/kernel.py` was removed on 2026-05-25 in commit `3d46e3c3b1afb587a4af408e8475f9f9cf1713c4`, whose message says template-pollutant files injected by FSA's `sync-template` workflow were being removed. The file's earlier history traces the package to commit `a262caa69083574282f35db8a57ce1d8969467bf` (2026-03-30, “feat: merge lkf + ukm into lkm”). This is strong evidence that the missing package was removed during template-pollution cleanup, rather than never having existed.

The source-bearing branches' root `LICENSE` is GPLv3 text and their `pyproject.toml` declares GPL-3.0-or-later. The current default branch's `.reuse/dep5` was added separately on 2026-11-03 by commit `d40ab14b62e317303d4a12c2bf483e6bfe2fcce3` explicitly as a “template file”; it names `fork-sync-all` as upstream and declares GPL-3.0-only. It is therefore not reliable evidence of LKM's original per-file licensing and appears to be another FSA template-pollution artifact. Do not apply that metadata to recovered source. The source-bearing branches have no `.reuse/dep5` file at their inspected heads. The original root-license commit is `856e9d77fb570521fb50e18425139ee045586ddd` (2026-03-30), described as adding the full GPL-3.0-or-later license. This narrows, but does not eliminate, the need for file-level copyright/provenance and dependency review.

The declared GitLab URL `https://gitlab.com/OSPF1896/lkm` remains unresolved through the available GitHub-only inspection path. Do not silently treat an older feature branch as canonical or import it without recording the selected source commit and comparing its package contents/history with the other source-bearing branches. The recovered source is now a concrete migration candidate; license, dependency, workflow, security and parity checks remain required.

Existing provider/backend behavior is the compatibility baseline. In BDFS, KernelManager, LkfBuildProvider, LocalFileProvider, local package installation and last-build installation must be routed through a common LKFM assessment gate before production promotion.

## Licensing blocker — do not flatten or relicense

The repositories' original licensing anchors must be separated from later FSA template-pollution artifacts; file-by-file rights review is still required:

- **LKF:** root `LICENSE` is GNU GPL version 2 text, added in the original LKF history on 2026-03-28 by commit `7f3e4477c00e529f48846f65a260d51766d7e1fa` (“Add GPL-2.0 LICENSE”). The current `.reuse/dep5` and `LICENSES/GPL-3.0-only.txt` were both added on 2026-11-03 as FSA “template file” commits (`a7641ccc31483db50e64af0f60e34ed504d23b95` and `34ca0c04837c1fdcf28b127b09a6aaff3407840f`). The dep5 names `fork-sync-all` as upstream and blanket-labels all files GPL-3.0-only, so it is not reliable evidence of LKF's original per-file licensing. The root license text alone does not settle the license grant for every source file.
- **LKM:** the original root GPLv3 license was added on 2026-03-30 by commit `856e9d77fb570521fb50e18425139ee045586ddd`, whose message describes it as GPL-3.0-or-later; source-bearing branches' `pyproject.toml` independently declares GPL-3.0-or-later. The current `.reuse/dep5` was added separately on 2026-11-03 as an FSA “template file” commit (`d40ab14b62e317303d4a12c2bf483e6bfe2fcce3`), names `fork-sync-all` as upstream and blanket-labels files GPL-3.0-only. It is not reliable evidence of the original LKM package's per-file licensing. Source-bearing branches inspected do not contain this dep5 file.
- **Cross-component compatibility:** do not assume LKF and LKM can be combined into one derivative work based on these root files alone. Establish exact per-file grants, original upstream rights, contributor/copyright provenance, and compatibility before importing or linking code.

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

All nine exposed branches were inspected by recursive Git tree. Four source-bearing branches contain the full `lkm/` package: `deps/update-infra-2026-05-11`, `deps/update-infra-2026-05-18`, `feat/flatpak-appimage`, and `feat/flatpak-real-hashes`. The other five branches (`main`, `feat/aqce-offline-foundation`, `integration/lkf-lkm-kernel-assurance`, and the two OpenOS-Project-OSP upstream snapshot branches) do not. The two dependency branches are the newest inspected source-bearing candidates.

The default branch has 201 Git blobs and the LKF default branch has 274 Git blobs (directory tree entries excluded). The LKM source package's disappearance from `main` is traced to the 2026-05-25 template-pollutant cleanup; the current `.reuse/dep5` is a later FSA template file added 2026-11-03. See the corrected LKM inventory above for exact commit anchors and licensing caveats.

No alternate branch has been promoted to canonical and no source was imported. Preserve candidate source history and compare branch contents before migration.
