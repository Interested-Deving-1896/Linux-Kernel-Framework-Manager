# UKM licensing metadata and workflow side-effect audit

## Scope and anchors

Read-only review of `Interested-Deving-1896/ukm@43827c0970e1c2fe3fdf3ed1f503324f2c41796e` on 2026-12-09. This is a targeted audit of repository-level licensing metadata and selected high-impact workflows, not a complete per-file copyright, dependency, or all-42-workflow review.

## Licensing and provenance findings

The current UKM repository has several signals that need reconciliation before source import:

- `pyproject.toml` names package `ukm`, declares `GPL-3.0-or-later`, and points its Repository/Issues URLs to `https://github.com/ukm-project/ukm`, not the inspected repository URL under `Interested-Deving-1896`.
- Root `LICENSE` contains GPLv3 text.
- `.reuse/dep5` identifies `Upstream-Name: fork-sync-all`, points `Source` to `https://github.com/Interested-Deving-1896/fork-sync-all`, and blanket-labels `Files: *` as `GPL-3.0-only` under “Interested-Deving-1896 contributors”. It also describes vendor and asset directories as first-party. This metadata does not align cleanly with the UKM package metadata and source URL; it cannot independently establish original authorship or the exact grant for every file.
- `debian/copyright` instead identifies `Upstream-Name: ukm`, gives `ukm contributors <ukm@example.com>` as contact, names `https://github.com/ukm-project/ukm` as source, and declares all files GPL-3.0+ with a generic 2026 copyright statement. The contact is placeholder-like and should be verified.
- The package metadata's GPL-3.0-or-later declaration differs from the REUSE dep5 blanket GPL-3.0-only declaration. This is a material metadata conflict, not something LKFM should resolve by choosing whichever label is more convenient.

**Disposition:** retain UKM's existing notices untouched; do not copy the REUSE dep5 into LKFM or infer a blanket GPL-3.0-only grant. Resolve the canonical upstream identity, actual contributors/copyright holders, file-level provenance, vendored/third-party origins, and intended GPL version grant with repository history and rights-holder confirmation. The LKM and LKF license review remains separate.

## Selected workflow audit

| Workflow | Observed behavior | LKFM disposition |
|---|---|---|
| `.github/workflows/mirror-osp-to-ooc.yaml` | On OSP only, force-pushes all branches and tags to `Interested-Deving-1896/ukm` using `MIRROR_TOKEN`; triggered by pushes, tags, schedule and manual dispatch. | Do not import. Cross-repository destructive write capability. |
| `.github/workflows/trigger-artifact-mirror.yml` | On published release, uses `SYNC_TOKEN` to dispatch `mirror-artifacts.yml` in `OSPF1896/fork-sync-all`. | Do not import into core CI. Separate explicit release/mirror integration only. |
| `.github/workflows/ppa-upload.yml` | Builds and uploads source packages to a Launchpad PPA; consumes GPG private key/passphrase and Launchpad identity/target secrets; triggers manually and on version tags. | Do not import. External package publication and signing are privileged release operations. |
| `.github/workflows/ota-self-update.yml` | Has `contents: write` and `pull-requests: write`; clones FSA OTA scripts, applies generated payload files, pushes a branch and opens an update PR. | Do not import. It is an autonomous cross-repository template/update mechanism with write scope. |
| `.github/workflows/ota-opt-in.yml` | Has `contents: write` and `pull-requests: write`; writes and pushes `.ota/config.yml`, then creates a registration issue in the resolved upstream repository. | Do not import. Explicitly mutates repository state and another repository's issue tracker. |
| `.github/workflows/sync-forks.yml` | Has `contents: write`; runs scheduled/manual fork sync and supports a `force` input; calls a script that synchronizes forks. | Do not import. Cross-repository branch synchronization is outside LKFM kernel lifecycle and core CI. |

These observations are based on workflow source text at the audited revision. They do not assert that a workflow has run, that secrets are currently configured, or that a particular external action succeeded. Review all remaining UKM workflows individually before any selective reuse. Pin and review all third-party actions, set least-privilege permissions, and separate release/mirror jobs from read-only validation.

## Required follow-up

1. Verify whether `ukm-project/ukm` is the intended canonical upstream and document the relationship to `Interested-Deving-1896/ukm`.
2. Verify actual copyright holders and contributors; replace placeholder contact details only with confirmed information.
3. Audit `.reuse/dep5` against Git history and each path, including any vendor/asset trees, before accepting it as authoritative.
4. Reconcile GPL-3.0-only versus GPL-3.0-or-later on a file-by-file basis; preserve all third-party notices.
5. Review the remaining workflows, actions, permissions, secrets and scripts before deciding whether any non-mutating CI checks are suitable for LKFM.
6. Keep LKFM's own CI read-only and never inherit PPA publishing, OTA self-update, force-mirroring or fork synchronization as part of the kernel manager.

## Status

- [x] Inspect UKM `pyproject.toml`, root license evidence, REUSE dep5 and Debian copyright metadata.
- [x] Inspect selected mirror, artifact-dispatch, PPA, OTA and fork-sync workflow definitions.
- [ ] Verify canonical upstream, copyright holders and exact per-file grants.
- [ ] Complete all-workflow and third-party action review.
- [ ] Complete vendored/third-party file provenance and dependency license review.

No UKM files were modified. No workflow was dispatched, no signing key or secret was accessed, no PPA or release was published, no mirror or OTA update was run, and no host kernel or production system was changed.
