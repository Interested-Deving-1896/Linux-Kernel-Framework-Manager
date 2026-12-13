# BDFS and KPort qualified-artifact consumers

LKFM exposes two metadata-only consumer adapters:

- `BDFSArtifactConsumer` creates a rootfs/image-planning handoff for an artifact
  with architecture and kernel-release metadata.
- `KPortArtifactConsumer` creates a target-profile handoff and additionally
  requires an explicit `profile_id`.

Both adapters require a version-1 `qualified` LKFM decision, an empty reasons
list, `lifecycle_authorized: false`, and exact equality of artifact ID, SHA-256
digest and source revision between the artifact and decision. Consumer policy
must have a versioned identity and a non-empty architecture allowlist.

The output preserves artifact/source/target identity and qualification policy
provenance. It intentionally excludes the artifact bytes and any credentials.
`transfer_performed` and `lifecycle_authorized` are always false.

These adapters are not deployment integrations: they do not transfer kernel
packages, assemble images, resolve hardware compatibility, install packages,
change boot configuration, or activate kernels. A real BDFS/KPort integration
must independently validate the handoff schema and retain LKFM's qualification
decision as provenance; it may not bypass LKFM or reinterpret this metadata
handoff as installation approval.
