# Workflow isolation and UKM adapter gates

## Scope and method

This audit enumerated all 42 YAML workflows in `Interested-Deving-1896/ukm` at `main` and retrieved each workflow file. The inventory below is a static capability/keyword screen, not a full semantic review of every action, third-party action, shell command, trigger, or transitive script. A flag means the file contains a matching permission, token/secret reference, trigger, or operation marker; it does not prove that the workflow always performs that action. Before reuse, review the exact workflow and every called script/action at a pinned revision.

No workflow was dispatched or executed as part of this audit. No secrets were read or changed, and no mirror, branch, release, package, Pages deployment, token, or repository state was mutated.

## Workflow inventory

| Workflow | Static review classification | LKFM disposition |
|---|---|---|
| `book-export.yml` | Documentation/build pipeline; host-operation keyword and manual trigger markers | Review called scripts; do not import wholesale |
| `cancel-stale-runs.yml` | Actions write permission; token reference; manual trigger | Exclude from core CI; separately authorize run cancellation |
| `check-accessibility.yml` | Contents write permission; token reference; host-operation keyword; manual trigger | Separate documentation maintenance; remove write access for validation-only use |
| `cleanup-branches.yml` | Token reference; manual trigger | Destructive branch cleanup; exclude |
| `create-readmes.yml` | Contents write permission; token reference; manual trigger | Separate content-generation workflow; not core CI |
| `deploy-book.yml` | OIDC/id-token write; token reference; manual trigger; Pages deployment | Deployment-only; exclude |
| `eco-audit.yml` | Contents write permission; token reference; manual trigger | Separate remediation workflow; review write targets and authorization |
| `enforce-agnostic-vendor.yml` | Manual trigger marker | Candidate for read-only policy check after semantic review |
| `generate-book-pages.yml` | Contents write permission; token reference; manual trigger | Documentation publication; exclude from core CI |
| `generate-sbom.yml` | Manual trigger marker | Candidate for isolated, read-only SBOM generation; verify artifact upload permissions |
| `gitbook-oss.yml` | Release/publish keyword; manual trigger | Publishing/deployment path; exclude |
| `integration.yml` | Host-operation keyword; manual trigger | Review exact integration targets; use disposable containers/VMs only |
| `lts-readmes.yml` | Contents write permission; token reference; manual trigger | Separate README maintenance; not core CI |
| `mirror-osp-to-ooc.yaml` | Force-push marker; token reference; manual trigger | Exclude; mirror propagation requires a separately scoped authorization |
| `notify-poller.yml` | Actions write permission; token reference; manual trigger | Exclude from core CI; action-run mutation is privileged |
| `ota-opt-in.yml` | Contents and pull-request write permissions; token reference; manual trigger | Exclude; writes opt-in configuration and may open upstream issue |
| `ota-self-update.yml` | Contents and pull-request write permissions; token reference; manual trigger | Exclude; pushes update branch and opens PR |
| `ppa-upload.yml` | Token/secret references; host-operation and publishing markers; manual trigger | Exclude; signed package publication is separately gated |
| `pr-automation.yml` | Pull-request write permission; token reference | Candidate only after per-action review and least-privilege redesign |
| `queue-manager.yml` | Actions write permission; token reference; manual trigger | Exclude; workflow-run queue mutation |
| `quota-monitor.yml` | Actions write permission; token reference; manual trigger | Separate quota-management automation; not core CI |
| `quota-reserve.yml` | Actions write permission; token reference; manual trigger | Separate quota-management automation; not core CI |
| `rate-limit-rerun.yml` | Actions write permission; token reference; manual trigger | Exclude; rerunning workflows is a provider mutation |
| `rate-limit-status.yml` | Token reference; manual trigger | Candidate for read-only status reporting after review |
| `readme-wizard.yml` | Contents and pull-request write permissions; token reference; manual trigger | Separate content automation; not core CI |
| `rebase-prs.yml` | Contents and pull-request write permissions; token reference; manual trigger | Exclude; rebasing/branch mutation requires explicit scope |
| `resolve-failures.yml` | Contents write permission; token reference; manual trigger | Remediation workflow; redesign as report-only first |
| `rotate-token.yml` | Contents and Actions write permissions; token reference; manual trigger | Exclude; credential/token lifecycle is separately authorized |
| `sync-forks.yml` | Contents write permission; token reference; manual trigger | Exclude; fork synchronization can mutate remote refs |
| `token-health.yml` | Force-push marker; token reference; manual trigger | Exclude pending semantic review; do not infer safety from workflow name |
| `translate-docs.yml` | Contents write permission; token reference; manual trigger | Separate content generation; not core CI |
| `translate-readmes.yml` | Contents write permission; token reference; manual trigger | Separate content generation; not core CI |
| `trigger-artifact-mirror.yml` | Token reference; release/artifact-mirror marker | Exclude; cross-repository dispatch is not core CI |
| `update-book-index.yml` | Token reference; manual trigger | Separate documentation maintenance; review write targets |
| `update-infra-deps.yml` | Token reference; manual trigger | Dependency update workflow; rebuild with pinned actions and review policy |
| `update-readmes.yml` | Contents write permission; token reference; manual trigger | Separate content maintenance; not core CI |
| `validate-config.yml` | Token reference; manual trigger | Candidate for read-only validation after confirming token is unnecessary |
| `validate-readme-render.yml` | Token reference; manual trigger | Candidate for read-only validation after confirming token is unnecessary |
| `verify-fork-integrity.yml` | Token reference; manual trigger | Candidate for read-only integrity check after confirming token scope |
| `vouch-check-pr.yml` | Pull-request write permission; token reference | Review as a separate PR governance integration |
| `vouch-manage.yml` | Contents and pull-request write permissions; token reference; manual trigger | Exclude from core CI; governance mutations require separate authorization |
| `vouch-sync-codeowners.yml` | Contents and pull-request write permissions; force-push marker; token reference; manual trigger | Exclude; CODEOWNERS/branch mutations require explicit scope |

## LKFM CI policy

LKFM core CI should be independently authored rather than copied from UKM/LKM workflows:

1. Use explicit least-privilege permissions at workflow and job scope. Contract, schema, lint, unit, and static-analysis jobs should be read-only.
2. Pin third-party actions to reviewed full commit SHAs; do not inherit floating tags without review.
3. Keep validation separate from remediation, branch/PR writes, fork sync, mirror propagation, releases, package publication, Pages deployment, token rotation, and Actions-run management.
4. Do not use repository secrets for read-only validation when public checkout or the GitHub-provided read token suffices.
5. Treat `workflow_dispatch` as a trigger, not as proof that the workflow is safe. Review inputs, permissions, scripts, action references, and all side effects.
6. Run distro/package-manager integration only in disposable, isolated containers or VMs with no host kernel, bootloader, EFI/NVRAM, firmware, or privileged device access.
7. Store test output and provenance as evidence; never turn missing tests, skipped jobs, `continue-on-error`, or `|| true` into a passing qualification result.
8. Build and inspect are separate from install/promotion. Every mutation path must pass the same LKFM authorization and artifact qualification contracts.

## UKM adapter safety gates

The inspected UKM manager implementation has useful protections (it records provider exceptions in `provider_errors`, refuses to remove the running kernel, and protects held kernels), but its API is not yet an LKFM-safe lifecycle boundary:

- `list_all()` returns a list even when one or more providers failed. LKFM must expose an explicit complete/partial inventory status and preserve provider-level errors; an empty or partial list must not imply a complete inventory.
- `install()` delegates to the selected provider and then runs DKMS autoinstall. Both effects need a plan/authorization boundary and a qualified artifact identity before execution.
- `remove()` delegates to the provider and then removes DKMS state. The running-kernel/held checks are useful but insufficient as a universal policy gate; LKFM must validate identity, target, authorization, and recovery constraints.
- `hold()` and `unhold()` are package-manager mutations and must be represented as explicit operations with evidence/results.
- Persistent user state is stored under `~/.config/ukm/state.json`; an LKFM adapter should not silently repurpose or overwrite it.

The initial adapter should therefore be read-only: discover capabilities, enumerate providers, report versions and structured failures, expose package/backend capability metadata, and produce plans. Add mutating adapters only after a common authorization interface, artifact manifest/qualification checks, transaction/rollback model, target compatibility tests, and explicit user approval exist.

## Remaining blockers

- Resolve UKM's upstream/source and file-level copyright/license provenance before copying code.
- Review all called scripts and third-party actions for each workflow selected for reuse.
- Build the read-only UKM adapter and contract tests before lifecycle operations.
- Reconcile UKM and LKM behavior without replacing either source lineage.
- Keep LKFM draft until source rights, adapters, parity, and runtime qualification are independently demonstrated.


## Implemented read-only adapter foundation

LKFM now contains two independently injectable adapters:

- `lkfm.adapters.UKMInventoryAdapter` consumes an initialized UKM manager, uses its inventory API and its explicit `provider_errors` mapping, and normalizes entries into the LKFM schema. It does not invoke install/remove/hold/unhold, DKMS, package-manager, or UKM state-write methods.
- `lkfm.adapters.LKMInventoryAdapter` consumes the recovered LKM manager shape. Because LKM's `list_all()` suppresses provider exceptions, the adapter enumerates each provider's read/list method directly and records each exception instead of relying on the lossy aggregate method. It does not invoke lifecycle methods.

Both adapters are dependency-injected and do not import UKM or LKM at LKFM package import time. This keeps source licensing and optional dependency concerns separate and lets contract tests use fakes. Both emit schema-v1 inventory results, preserve `ukm` versus `lkm` source identity, and fail closed when provider inventory cannot be established. Unit tests exercise success, provider failures, mixed outcomes, empty provider sets, invalid manager inputs, and validation against the shared JSON Schema.

Important limits: these are read-only inventory adapters, not complete runtime integrations. They have not yet been exercised against installed UKM/LKM environments or real distro providers. Provider enumeration may perform provider-defined read/network/cache work; it is not guaranteed offline. The LKM adapter deliberately bypasses LKM's aggregate `list_all()` only because that implementation discards provider errors. No lifecycle methods are exposed through these adapters.


## LKF dry-run adapter boundary

LKF's `lkf.sh` exposes many commands with materially different effects. Its README and dispatcher identify `info` as host inspection, `remix --dry-run` as command-plan output, and build/install/image/DKMS/profile operations as potentially mutating. LKFM therefore adds only `LKFRemixDryRunAdapter` at this stage.

The adapter invokes a fixed argument vector through Bash: `lkf.sh remix --dry-run --file <descriptor>`. It does not use a shell command string, and does not expose arbitrary LKF subcommands, build flags, install, DKMS, image writes, or boot operations. It returns the exact command, stdout/stderr, return code and an explicit `executed_build: false` marker. A non-zero planner exit is rejected.

The unit tests mock process execution to verify the fixed argument vector and failure mapping. They do not prove runtime behavior against an installed LKF checkout. Before live use, qualify the dry-run behavior in a disposable workspace and verify the actual entrypoint, descriptor parsing, and output against the pinned LKF revision. Never infer that a user-supplied LKF command is safe merely because the adapter accepts a descriptor path.


### LKF subprocess environment hardening

A follow-up source review confirmed that `lkf.sh` sources shared shell modules and performs host detection before dispatching to the remix planner. The planner's dry-run branch returns before executing the generated build command, but executing source-controlled shell code still requires a constrained process boundary. The adapter now resolves Bash to a fixed system path, rejects an entrypoint symlink that escapes the pinned source tree, and launches with a minimal environment (`PATH`, locale, explicit `LKF_ROOT`, color-off and Python user-site/bytecode controls only). In particular, it does not inherit caller credentials, `BASH_ENV`, `LD_PRELOAD`, `PYTHONPATH`, or proxy variables. Unit tests assert the environment allowlist and entrypoint containment. This is defense in depth, not a sandbox: only run the adapter against a reviewed, pinned LKF checkout in a disposable workspace.
