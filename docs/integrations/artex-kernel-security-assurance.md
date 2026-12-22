# ARTEX integration: kernel security assurance

## Decision

Treat [BaaRai/ARTEX](https://github.com/BaaRai/ARTEX) and the local
[Interested-Deving-1896/ARTEX](https://github.com/Interested-Deving-1896/ARTEX)
repository as security-assessment systems that can provide optional, externally
operated evidence to LKFM. ARTEX is not a kernel build system, kernel test
harness, source-of-truth, or qualification authority.

The initial integration is an out-of-process, metadata-only evidence adapter.
Do not vendor ARTEX into LKFM or import its Go packages into kernel build tools.
Keep its AGPL-3.0 licensing and service boundary explicit; any future combined
distribution or derivative work requires a separate license review.

## Responsibilities

- LKFM owns kernel source identity, patch/config/toolchain provenance,
  artifact digests, target compatibility, qualification policy, evidence
  normalization, and lifecycle authorization.
- ARTEX may conduct separately authorized security assessments of explicitly
  scoped services and assets associated with kernel development and
  distribution: build APIs, artifact registries, package/update endpoints,
  signing/metadata services, and test-lab web interfaces.
- Kernel-native validation remains in KUnit, kselftest, syzkaller, compiler
  diagnostics, static analysis, reproducible-build checks, and architecture/
  hardware test matrices. ARTEX findings do not replace these.
- Flavour repositories provide exact source/config/patch/build identity and
  consume LKFM's normalized assessment result; they do not reinterpret raw
  ARTEX output as a pass.

## Evidence hand-off

A future adapter must produce a versioned, signed or independently authenticated
assessment envelope binding at least:

- ARTEX repository, release/version, immutable commit and deployment identity;
- task/assessment ID, start/end times, operator and approval record;
- exact authorized target allow-list and its digest, exclusions, and scope
  decision source;
- LKFM source commit, flavour, patch/config digests, architecture, build ID,
  artifact SHA-256, and target profile where applicable;
- ARTEX task configuration, tool/agent profile, scanner/tool versions, and
  execution mode;
- finding IDs, severity, confidence, disposition, evidence object digests,
  redaction status, and retest lineage;
- explicit coverage, skipped checks, errors, and completion state.

The adapter must recompute or independently verify digests and exact bindings.
An ARTEX task ID, dashboard status, screenshot, or goal_met state alone is not
qualification evidence. Missing, stale, partial, unverifiable, or mismatched
records yield indeterminate; confirmed policy violations yield blocked.
Only LKFM's own evaluator can decide whether the resulting evidence satisfies
a kernel-artifact policy. lifecycle_authorized remains false unless a distinct
LKFM lifecycle authorization is granted.

## Scope and execution safety

ARTEX is an offensive-security tool. No scan, exploit, fuzzing campaign, traffic
capture, or active probing may run against upstream projects, public services,
third-party infrastructure, or production endpoints without written,
target-specific authorization. Default integration mode is offline inventory,
schema validation, evidence import, and dry-run planning.

Every live ARTEX task must have an explicit per-task allow-list, explicit deny
rules, rate/concurrency/time budgets, an operator, and an approval record.
Review imported scanner output before ingestion: ARTEX documents that
ingest_bbot trusts scanner-provided scope metadata, and that tasks without an
allow-list can admit non-blocked in-scope assets. Do not treat scanner scope
labels as an independent authorization proof. Keep credentials, raw secrets,
unredacted traffic, and private keys out of LKFM manifests and CI logs.

## Rollout

1. **Completed at the inspected snapshot:** compare the full recursive tracked
   trees and main-branch history. The local fork is 154 commits behind upstream,
   zero commits ahead, has 167 upstream-only files, no fork-only files, and 475
   differing common-file blobs. Exact pinned commits and limitations are recorded
   in the source-provenance section below.
2. **Pending:** complete license, provenance, security-advisory,
   deployment-isolation, and supported-version review.
3. **Implemented in LKFM PR #30:** versioned assessment-envelope schema,
   offline fixture, expiry and allow-list digest validation, and fail-closed
   transport dispositions.
4. **Implemented across stacked LKFM PRs #30 and #36:** offline import of
   ARTEX findings JSON plus optional Ed25519 detached-signature verification
   integrated into the envelope validator. Bare findings imports remain
   unverified and incomplete. Authenticated API fetching, complete
   coverage/evidence reconciliation, and independent source-to-artifact
   verification remain pending.
5. **Implemented across LKFM PRs #30 and #36:** SHA-256-native offline CI;
   PR #30's 12 contract tests pass and PR #36's combined 18 contract/signature
   tests pass on the exact PR head.
6. **Not started:** opt-in lab-only integration tests after separate written
   scope authorization; production scanning remains disabled by default.

## Non-goals

This integration does not execute ARTEX, build or install kernels, load modules,
modify boot/EFI/NVRAM/firmware state, publish releases, propagate mirrors, or
authorize deployment. It does not grant ARTEX agents general access to FSA,
GitHub, GitLab, build credentials, signing keys, or kernel release workflows.

## Available offline ARTEX export path

The community ARTEX source exposes an authenticated findings export at
`GET /api/exploration/findings/export?scope=all&format=json`. It returns a
JSON array of ARTEX finding DTOs. The traffic subsystem separately exposes
`GET /api/traffic/export/har`; HAR is supplementary traffic data, not a
complete assessment envelope. Both routes require an authenticated ARTEX bearer token. Export only from an ARTEX instance and findings collection that
the operator is authorized to access.

LKFM PR #30 now supplies an offline importer:
`tools/artex_contract/import_findings.py`. It reads a previously downloaded
JSON export and a separately reviewed LKFM context envelope; it does not
contact ARTEX, run tasks, or scan targets. Example:

```bash
python tools/artex_contract/import_findings.py findings.json \
  --context reviewed-context.json --output assessment-envelope.json
python tools/artex_contract/validate.py assessment-envelope.json
```

The importer deliberately marks authentication unverified, coverage incomplete,
and each finding's policy classification unknown because the findings export
does not prove signer identity, full assessment coverage, or target authorization.
Its result therefore remains `indeterminate` until an independent trust
mechanism and complete evidence/coverage records are supplied and verified.
It never infers authorization or kernel qualification from ARTEX status, findings,
or traffic captures. The importer omits finding narrative/body content and does
not ingest HAR traffic as proof. No credential belongs in the context envelope.

The JSON schema requires assessment expiry; expired or time-inconsistent
envelopes are indeterminate or invalid. The dedicated CI workflow initializes
Git with SHA-256 object format to match LKFM's repository and runs fixture-only
validation without network targets.


## Detached-signature validation hand-off

The standalone verifier proposal in [PR #35](https://github.com/Interested-Deving-1896/Linux-Kernel-Framework-Manager/pull/35) was superseded and closed unmerged; its replacement is stacked [PR #36](https://github.com/Interested-Deving-1896/Linux-Kernel-Framework-Manager/pull/36). PR #36 contains the offline Ed25519 verifier and wires it into the envelope validator. After the stacked PRs are reviewed and merged in dependency order, an operator can validate a normalized envelope with a detached
signature and an out-of-band trust store:

```bash
python -m pip install jsonschema==4.25.1 cryptography==44.0.3
python tools/artex_contract/validate.py assessment-envelope.json \
  --signature assessment-envelope.sig.b64 \
  --trust-store operator-trust-store.json \
  --verified-output verified-envelope.json
```

The signature covers the canonical normalized envelope, not ARTEX's raw
findings-export DTO. The current ARTEX findings export does not supply this
signature; an authorized operator or independent attestation service must sign
the completed envelope. The trust store is never embedded or fetched by LKFM.
Signature validity proves only that the payload matches an operator-trusted
key. It does not establish target authorization, complete coverage, evidence
sufficiency, or kernel qualification. In particular, signing an imported
findings-only envelope does not clear the importer's incomplete-coverage and
unknown-policy markers; the disposition remains indeterminate until those
independent checks are satisfied.


## ARTEX source and fork provenance snapshot

The source repositories are not currently equivalent. At the inspected snapshot
(2026-12-22), upstream `BaaRai/ARTEX` main was
`3657df562e14e4ff52ddc90b3838e0778dcaae74`; the local fork
`Interested-Deving-1896/ARTEX` main was
`2da648a86574281a769bf7016abb595cc202842f`. GitHub's fork comparison reports
the local fork as 154 commits behind upstream and zero commits ahead. A complete
recursive tracked-file tree comparison found 2,327 upstream files and 2,160
fork files: 167 upstream-only files, no fork-only files, and 475 common file
paths with differing blob contents. These are point-in-time branch snapshots,
not a permanent parity claim.

Treat BaaRai/ARTEX as the upstream source of record and the Interested-Deving-1896
repository as a stale downstream fork/continuation at the pinned commit above.
Do not merge the two codebases, vendor either tree, or assume the fork contains
the upstream security fixes. The LKFM adapter records the exact repository and
immutable commit used by an assessment. Any future fork synchronization or
source replacement is a separate change requiring a reviewed update plan and
its own authorization; this integration does not modify either ARTEX source
repository.
