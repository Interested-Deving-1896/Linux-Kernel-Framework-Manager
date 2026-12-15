# Read-only Ed25519 public-key resolver

`FileSystemEd25519PublicKeyResolver` supplies the public-key resolver callable
expected by LKFM's Ed25519 attestation verifier.

## Provisioning contract

- The operator provisions exactly 32 raw Ed25519 public-key bytes per entry.
- The filename is `sha256-<lowercase-hex-fingerprint>.ed25519.pub`.
- The directory and key files must not be group/world writable.
- The resolver opens the directory and entry without following symlinks, uses
  directory-relative file opening, requires a regular file, and checks the
  key's SHA-256 fingerprint before returning bytes.
- Missing, malformed, substituted, writable, or unsafe entries fail closed.

## Security boundary

This is a read-only resolver for public keys. It does not provision or rotate
keys, store private material, establish who authorized a key, validate trust
root lifecycle metadata, fetch revocation evidence, or checkpoint audit logs.
The existing Ed25519 attestation verifier must still check the trust-root
record, validity window, and current revocation status before using the key.
The trust directory must be provisioned and protected by an independently
authorized deployment process; this adapter does not make a mutable host
filesystem a hardware-backed trust anchor.
