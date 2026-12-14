# Persistent trust-root metadata store

LKFM now provides a SQLite-backed public trust-root metadata store. It complements the trust-root schema and freshness checker; it does not store private keys, credentials, or signing material.

## Write controls

- Every create/update requires an operation-scoped authorization object and an injected authorization verifier. There is no implicit allow path.
- Updates use optimistic concurrency: the caller must supply the exact current version. Stale writes fail rather than overwrite concurrent changes.
- Key fingerprints are immutable for a root identity. Key rotation creates a new root with a distinct identity and an explicit supersedes reference.
- Revoked and retired roots cannot be reactivated. There is no delete API.
- The stored record is validated against the versioned trust-root JSON Schema.

## Audit and storage

Each successful write atomically appends an event to a SHA-256 hash-linked audit chain. verify_audit_chain detects altered, reordered, or removed events relative to the retained chain. The database file is restricted to mode 0600 where the platform permits it; SQLite uses full synchronous commits and foreign-key enforcement.

The local hash chain is tamper-evident, not tamper-proof. A privileged actor who can rewrite the database can recompute the chain. Production use therefore requires an independently protected, externally checkpointed audit root, protected backups, filesystem/host access controls, and a qualified authorization verifier. The test suite does not provide those operational controls.

## Integration

The store's resolve(fingerprint) method is directly usable as the root_resolver for TrustRootRevocationChecker. Production authorization verification must validate a signed, scoped approval and bind it to the exact proposed record, action, current version, and policy. Tests use a fake verifier only.

No trust root is provisioned or activated by this PR. It performs no key generation, rotation, revocation publication, network lookup, scanner execution, artifact lifecycle action, host mutation, module load, boot change, firmware operation, or reboot.
