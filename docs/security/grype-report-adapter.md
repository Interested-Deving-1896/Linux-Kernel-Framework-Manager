# Grype report adapter

The lkfm.providers.grype.normalize_grype_report function converts an exact UTF-8 Grype JSON report into LKFM's normalized kernel vulnerability assessment shape.

## Trust and identity boundaries

- The caller supplies exact report bytes and the artifact digest, source repository/revision, target identity, assessment ID, and assessment timestamp. None of those identities are inferred from an untrusted scanner report.
- The report must identify Grype and include scanner version plus advisory database version/build timestamp.
- A process supervisor must explicitly provide scan_completed=true before the normalized assessment can be marked complete. A syntactically valid report alone does not prove successful process completion.
- Every Grype match becomes an open finding. Fix availability is not proof of remediation, and the adapter never infers mitigated or not_affected.
- Unsupported or missing severities become unknown; malformed identity or report structure raises ValueError and must not be treated as an empty scan.
- grype_report_digest fingerprints the exact report bytes for archival/audit use.

## Deliberate limitations

This is an offline report parser, not a Grype process runner. It does not install or invoke Grype, download/update the Grype database, access the network, inspect kernel artifacts, decide applicability, or authenticate the report or database. The caller must preserve the exact report and database snapshot bytes and pass them through the existing authenticated-attestation path. The signed attestation and qualified Ed25519 trust-root chain remain mandatory.

The adapter does not create lifecycle authorization. It cannot build, stage, install, remove, load, boot, or activate a kernel. A report with findings remains blocked by the existing gate until separately reviewed evidence justifies a disposition.
