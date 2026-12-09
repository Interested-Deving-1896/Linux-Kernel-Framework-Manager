# UKM/LKM file-level lineage comparison

## Snapshot anchors

This comparison uses recursive Git trees from the following immutable revisions:

| Source | Revision | Blob files | Package files | Tests | GitHub Actions workflows |
|---|---|---:|---:|---:|---:|
| UKM `main` | `43827c0970e1c2fe3fdf3ed1f503324f2c41796e` | 194 | 41 under `ukm/` | 26 under `tests/` | 42 |
| LKM `deps/update-infra-2026-05-18` | `c03afdf959161063b06457efb63c034b8c573e94` | 77 | 40 under `lkm/` | 6 under `tests/` | 6 |
| LKM merge commit | `a262caa69083574282f35db8a57ce1d8969467bf` | compared as historical tree | 40 under `lkm/` | — | — |

Counts are Git blob counts, not LOC or a measure of completeness. Tree snapshots are exact; content equality is assessed using Git blob object IDs.

## Direct package comparison

The package trees share 32 relative paths after mapping `ukm/` to `lkm/`. Only **one of those 32 corresponding paths has an identical Git blob**. The remaining 31 same-path files have different blob IDs. This demonstrates substantial code divergence; the shared directory layout must not be mistaken for source equivalence.

### UKM-only package paths

- `ukm/core/changelog.py`
- `ukm/core/cpu.py`
- `ukm/core/dkms.py`
- `ukm/core/notify.py`
- `ukm/core/providers/aur.py`
- `ukm/core/providers/distro_native.py`
- `ukm/core/providers/mainline_ppa.py`
- `ukm/gui/widgets/changelog_panel.py`
- `ukm/gui/widgets/progress_panel.py`

### LKM-only package paths

- `lkm/core/backends/nix.py`
- `lkm/core/backends/xbps.py`
- `lkm/core/providers/distro.py`
- `lkm/core/providers/lkf_build.py`
- `lkm/core/providers/mainline.py`
- `lkm/core/providers/nixos.py`
- `lkm/core/providers/void.py`
- `lkm/gui/widgets/lkf_build_dialog.py`

### Representative divergent contracts

- `KernelVersion`: UKM stores the raw version and parses prerelease tags (including `rc` and `pre`) with an explicit ordering policy; LKM stores major/minor/patch plus a suffix and its equality/order implementation ignores the suffix. These semantics are not interchangeable.
- `KernelFamily`: UKM has `LOCAL` and `CUSTOM`; LKM has `LOCAL_FILE` and `LKF_BUILD`. A mapping must preserve unknown/custom values and local-build identity.
- `KernelEntry`: UKM includes description, size, checksum and source URL metadata; LKM includes a required flavor and local path. Adapters must not silently drop evidence.
- `pyproject.toml`: UKM uses `docopt>=0.6.2`; LKM uses `docopt-ng>=0.9` and `requests>=2.31`. Both require Python 3.11+ and provide optional Qt bindings, but package names, CLI entry points and dependency closures differ.
- Provider/backend layouts differ. UKM has AUR, distro-native and mainline PPA providers plus DKMS/CPU/changelog/notification modules; LKM adds LKF-build and NixOS/Void paths and has distinct Nix/xbps backends.
- Test trees differ materially: UKM has a larger set of focused provider/backend/CLI/GUI-adjacent tests and an integration test directory; the recovered LKM candidate has six test modules including LKF bridge coverage. Test counts are not a quality score; parity must be measured by capability and safety behavior.

## Workflow and repository automation boundary

UKM's inspected tree contains 42 GitHub Actions workflows, compared with six in the recovered LKM candidate. UKM's workflow set includes extensive repository-management, quota/token, documentation/book, OTA, translation, mirror, PPA and artifact automation. These are not kernel-management runtime components. Each workflow would require independent review of triggers, permissions, secrets, third-party actions, write scopes and cross-repository effects before any selective reuse. Do not copy the workflow directory into LKFM.

The recovered LKM candidate's six workflows include CI, AppImage/Flatpak release builds, package publishing, OOC mirroring and FSA artifact-mirror dispatch. The existing LKM audit already records why release publishing and cross-repository mutation must not be inherited by core LKFM CI.

## Licensing and provenance interpretation

Both inspected `pyproject.toml` files declare GPL-3.0-or-later, and both repositories contain GPLv3 license material. This does not establish per-file authorship, third-party provenance or compatibility for every file. UKM also has a REUSE dep5 file and Debian copyright metadata that need to be reconciled path-by-path with source history. Preserve both projects' independent notices and history. Do not infer a blanket license grant from the package metadata alone, and do not assign a repository-wide LKFM license at this stage.

The historical LKM commit `a262caa69083574282f35db8a57ce1d8969467bf` explicitly says “feat: merge lkf + ukm into lkm”. The tree comparison above shows that this historical merge did not make later UKM and recovered LKM snapshots identical. UKM continued to evolve under its own namespace and has UKM-only files and divergent versions of shared-path modules.

## Migration decision

1. Keep `ukm` and `lkm` as separately traceable components and namespaces.
2. Keep `c03afdf959161063b06457efb63c034b8c573e94` as the preferred provisional recovered LKM snapshot only; do not label it canonical upstream.
3. Do not import either implementation wholesale or choose one as a replacement based only on file counts or commit ancestry.
4. Build a capability matrix and explicit adapter mappings for version parsing, family/status enums, entry metadata, provider errors, providers, package backends, CLI, GUI and lifecycle actions.
5. Preserve UKM-only and LKM-only capabilities as separate adapter features until their behavior is tested and ownership is decided.
6. Add contract/parity tests for every mapping, including unknown enum values, prerelease ordering, checksum/source evidence, provider partial failures and target architecture.
7. Review UKM's REUSE/debian copyright and all third-party notices, plus the two workflow sets, before source transfer.
8. Keep every mutating lifecycle action behind LKFM authorization, running-kernel protection, artifact qualification and rollback controls.

## Status

- [x] Compare exact UKM main, recovered LKM candidate and historical LKM merge tree anchors.
- [x] Compare package path overlap and Git blob identity.
- [x] Identify UKM-only and LKM-only package paths.
- [x] Compare dependency declarations, package entry points, tests and workflow counts.
- [x] Record material data-model divergence.
- [ ] Complete per-file copyright/REUSE/debian and third-party provenance review.
- [ ] Review every UKM workflow's actual permissions and side effects before selective reuse.
- [ ] Build executable adapter and parity tests.
- [ ] Decide long-term package ownership only after parity and licensing gates pass.

No source code was imported or changed in UKM or LKM. No workflows were dispatched, no packages installed, and no host kernel, module, bootloader, EFI/NVRAM, firmware or production system was modified.
