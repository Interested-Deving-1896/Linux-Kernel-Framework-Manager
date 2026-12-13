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


## Recovered LKM candidate: CI, workflow and runtime audit (2026-12-08)

Candidate anchor: `Interested-Deving-1896/lkm@c03afdf959161063b06457efb63c034b8c573e94` (`deps/update-infra-2026-05-18`). This branch contains the complete Python package tree, six unit-test modules, `pyproject.toml`, and six GitHub Actions workflows. It has no submodules, lockfile or vendored runtime tree in the inspected recursive tree. Declared runtime dependencies are `docopt-ng>=0.9` and `requests>=2.31`; optional GUI dependencies are PySide6/PyQt6. Dev extras include pytest, pytest-cov, ruff, mypy and PySide6.

### Existing CI evidence and limitations

The candidate commit has a successful CI run, [26034603386](https://github.com/Interested-Deving-1896/lkm/actions/runs/26034603386), with nine completed jobs covering the Ubuntu/Python test matrix, Alpine tests, mypy and three package-manager integration job names. This is useful historical evidence, not an LKFM validation run.

The integration jobs are explicitly non-blocking (`continue-on-error: true`) and their commands end in `|| true`. The inspected tree contains no `tests/integration/` directory or the referenced `test_apt_backend.py`, `test_xbps_backend.py`, or `test_pacman_backend.py` files. Therefore their green job conclusions cannot be treated as integration-test evidence. The hard CI quality gate is the unit-test/lint/type-check matrix. Tighten the workflow and restore real integration tests before relying on package-manager behavior.

### Workflow side effects — do not copy wholesale

- `mirror-osp-to-ooc.yaml` force-pushes all branches and tags to the OOC mirror using `MIRROR_TOKEN` (guarded to run only in `OpenOS-Project-OSP/lkm`). Do not import this cross-repository mutation workflow into LKFM.
- `trigger-artifact-mirror.yml` uses `SYNC_TOKEN` to dispatch an FSA artifact-mirroring workflow after releases. Keep disabled/omitted until separately designed and authorized for LKFM.
- `publish.yml` publishes distributions to TestPyPI/PyPI using OIDC (`id-token: write`) on version tags. It requires trusted-publisher configuration and should not be inherited without a deliberate release policy.
- `appimage.yml` and `flatpak.yml` build release artifacts and upload them to GitHub Releases with `contents: write`; Flatpak also supports manual dispatch. Keep release permissions out of the core LKFM CI workflow.
- The candidate CI workflow does not declare an explicit top-level least-privilege `permissions` block and uses floating major action tags. Rebuild LKFM CI with explicit read-only permissions and pinned, reviewed actions.

### Runtime safety and integration gaps

- `KernelManager.list_all()` catches and discards every provider exception. This can make a partial or failed inventory look like a complete successful result. LKFM must return structured provider errors and mark inventory incomplete.
- `KernelManager.install_local()` bypasses normal provider selection and delegates directly to a package backend. `LocalFileProvider.install_from_path()` checks only file existence and extension; it does not verify package identity, architecture, source revision, digest, signature, trust, vulnerability state or target compatibility.
- `install_last_build()` chooses the first filename match and falls back to any supported package in the output directory. It has no deterministic build manifest or provenance binding. This must be replaced by an exact artifact-manifest lookup.
- `LkfBuildProvider.install()` builds and then immediately installs the selected package. CLI build/remix commands also expose `--install`. LKFM must split build from promotion and route every install path through the shared fail-closed qualification gate.
- The NixOS backend edits `/etc/nixos/configuration.nix` or `flake.nix` and runs privileged `nixos-rebuild switch`; apt and other backends invoke privileged package-manager operations. These are real host mutations, not safe inspection operations. Do not execute them in this audit or automatically expose them through LKFM's default path.
- Existing tests mock package-manager subprocess calls. They are useful unit coverage but do not prove real distro integration, rollback behavior, boot safety or kernel artifact trust.

The recovered source is a credible migration candidate, not production-ready LKFM integration. Preserve its source commit and history; first reconcile per-file grants, inspect all candidate-branch diffs, harden inventory/error semantics, implement the common artifact gate, separate build/plan from host mutation, and replace unsafe or unrelated automation.


## UKM source inventory and relationship to LKM (2026-12-09)

Repository: [Interested-Deving-1896/ukm](https://github.com/Interested-Deving-1896/ukm). Observed default branch: `main`; observed head: `43827c0970e1c2fe3fdf3ed1f503324f2c41796e`. The current README describes a Python 3.11+ kernel-management application with a shared CLI/optional Qt GUI core, distro providers and package backends, Debian packaging, desktop notification workflows, and tests. The package namespace is `ukm`; entry points are `ukm.cli.main:main` and `ukm.gui.app:main`.

The current `pyproject.toml` declares GPL-3.0-or-later, runtime dependency `docopt>=0.6.2`, optional PySide6/PyQt6 GUI dependencies, and the `ukm`/`ukm-gui` entry points. The root `LICENSE` contains the GNU GPL version 3 text. This is stronger licensing evidence than the README's generated “license not detected” placeholder, but still does not establish every file's authorship, third-party origin or per-file grant. Complete a file-level audit before importing or combining UKM with LKF/LKM.

### Relationship to LKM — material provenance clue

LKM's recovered source history includes commit `a262caa69083574282f35db8a57ce1d8969467bf` dated 2026-03-30, with message “feat: merge lkf + ukm into lkm”. This explicitly identifies UKM as an input to the LKM implementation. UKM's own history continues independently; its 2026-03-30 v0.1.1 commit `25f1374dade35a9a6439cab8fd8728465f2935c0` records further UKM development, including an update command, dry-run behavior, provider-error reporting in the GUI, changelog fixes and expanded tests. This establishes a meaningful lineage relationship, but does not prove that current UKM and the recovered LKM package are identical or that either is the sole canonical implementation.

**Migration decision:** retain UKM and LKM as separate provenance lanes. Treat `lkm@c03afdf959161063b06457efb63c034b8c573e94` (`deps/update-infra-2026-05-18`) as the preferred *provisional recovered LKM snapshot*, not as an authoritative replacement for UKM or as a final canonical upstream. Before import, compare the exact UKM main tree and history against the LKM merge commit and all four LKM source-bearing branches; produce a file-level origin map, identify UKM-only/LKM-only/diverged files, and reconcile tests, dependencies, workflows, license notices and package behavior.

### UKM runtime and workflow controls

UKM's `KernelManager.list_all()` records provider exceptions in `provider_errors` rather than discarding them, which is an improvement over the inspected recovered LKM implementation. However, it still returns a list of entries without a first-class completeness result, so LKFM should normalize both projects to a structured result with `complete`, `provider_errors`, warnings and entries. UKM's `install()`, `remove()`, `hold()`, `unhold()` and `remove_old()` are mutating lifecycle operations; DKMS rebuild/removal is also invoked by install/remove. These must be represented as explicit plans and routed through LKFM authorization, artifact qualification, running-kernel protection and rollback policy. Do not execute them during migration or CI.

The current UKM README documents workflows for mirroring, PPA upload, PR rebasing and artifact mirroring. Treat those as source-project automation, not LKFM runtime components. Inspect workflow permissions, token use, mirror destinations and publishing effects individually; do not copy these workflows wholesale into LKFM. In particular, omit/disable release publishing and cross-repository mutation in the initial monorepo CI.

### Migration status

- [x] Add UKM as a separately identified source component in LKFM architecture and registry.
- [x] Record current UKM source head, package namespace, entry points and initial license evidence.
- [x] Record LKM's explicit “merge lkf + ukm into lkm” provenance clue.
- [ ] Compare UKM main and LKM recovered candidate file-by-file and commit-by-commit.
- [ ] Audit UKM file-level copyrights, third-party code, dependencies and workflow side effects.
- [ ] Implement UKM and LKM compatibility adapters against the common LKFM provider/lifecycle contracts.
- [ ] Run isolated tests and behavior parity without privileged host mutations.

No UKM source code has been imported or modified. No UKM workflows were dispatched, no packages installed, and no host kernel, module, bootloader, EFI/NVRAM, firmware or production system changed.


## Completed UKM/LKM tree comparison (2026-12-09)

A file-level tree comparison is now recorded in [ukm-lkm-lineage-comparison.md](ukm-lkm-lineage-comparison.md). At the inspected anchors, UKM main contains 41 package files, the recovered LKM candidate contains 40, and their normalized package paths overlap at 32 files. Only one corresponding path has an identical Git blob; 31 same-path files differ. UKM has nine package-only paths, LKM has eight package-only paths, and their kernel-version/family/entry data models and dependency declarations differ. UKM's tree contains 42 Actions workflows versus six in the LKM candidate; do not transplant either workflow directory. These findings confirm that the two codebases are related but materially divergent.

This comparison strengthens the decision to retain distinct `ukm` and `lkm` namespaces and build explicit adapters/parity tests. It does not establish a canonical source or complete the per-file license review. The provisional LKM recovery anchor remains provisional. No code was imported.


## UKM license metadata and selected workflow audit (2026-12-09)

The targeted review is documented in [ukm-license-and-workflow-audit.md](ukm-license-and-workflow-audit.md). UKM's `pyproject.toml` points to `ukm-project/ukm` and declares GPL-3.0-or-later; the REUSE dep5 instead names `fork-sync-all` as upstream/source and blanket-labels files GPL-3.0-only; Debian copyright points to `ukm-project/ukm` and declares GPL-3.0+ but uses placeholder-like contact metadata. These are conflicting provenance/license signals. Preserve notices and do not treat the dep5 as conclusive until canonical upstream, rights holders and per-file grants are verified.

Selected UKM workflows have consequential effects: force-push mirroring with `MIRROR_TOKEN`, artifact-mirror dispatch with `SYNC_TOKEN`, Launchpad PPA publication using GPG/Launchpad secrets, OTA self-update with contents/PR write access, OTA opt-in that writes the repository and creates an upstream issue, and fork synchronization with contents write scope. None were run. Do not import these workflows into LKFM core CI. The audit is targeted, not a complete review of all 42 workflows.


## Complete UKM workflow inventory and adapter gates (2026-12-10)

The full 42-workflow static inventory and UKM adapter safety gates are documented in [workflow-isolation-and-ukm-adapter-gates.md](workflow-isolation-and-ukm-adapter-gates.md). Each workflow file was retrieved and screened for permission declarations, token/secret references, branch/PR/Actions writes, force-push, publishing, host-operation, deployment and dispatch markers. This is a capability/keyword screen, not a complete semantic review of called scripts and third-party actions; workflow dispatch triggers are not themselves evidence of safety or danger.

The audit reinforces the separation between validation and mutation. Mirror/fork synchronization, OTA, PPA/package publishing, Pages deployment, token rotation, Actions-run management, branch/PR automation and content writes are excluded from LKFM core CI. Candidate read-only checks still require semantic review and least-privilege redesign. No UKM workflow was executed and no secrets or remote state were changed.

The same document defines the first UKM adapter as read-only: provider discovery, structured inventory with explicit completeness, capability reporting and plans. UKM lifecycle operations (install/remove/hold/unhold, DKMS effects and remove-old) remain blocked until authorization, artifact qualification, transaction/rollback and isolated target tests are in place.
