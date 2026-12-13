# Offline peer-provider fixture pins

`manifests/provider-fixture-pins.json` records the exact source anchors used by
the LKFM adapter audit:

- LKF: observed default-branch snapshot `32ba13d34590582aaa19fccbfa3679a88e8179d4`.
- UKM: observed default-branch snapshot `43827c0970e1c2fe3fdf3ed1f503324f2c41796e`.
- LKM: recovered source-bearing non-default candidate
  `deps/update-infra-2026-05-18` at
  `c03afdf959161063b06457efb63c034b8c573e94`. This is explicitly not marked
  canonical because LKM's current default branch lacks the recovered Python
  package and the candidate still needs upstream/source-owner confirmation.

The fixture manifest pins provenance; it does not imply those source trees were
checked out or executed in CI. Existing tests use injected fakes and temporary
files to exercise the LKFM adapter contracts. Their status is
`fixture-only`, with no live source execution and no mutations. LKF coverage is
limited to a mocked remix dry-run planner; UKM and LKM coverage is read-only
inventory normalization and provider-error preservation.

Before live disposable-environment qualification, re-fetch each exact source
revision, verify repository/ref reachability, inspect dependencies and file-level
licensing, then run isolated source-provider tests. Do not promote the recovered
LKM candidate to canonical without resolving its source branch and provenance.
