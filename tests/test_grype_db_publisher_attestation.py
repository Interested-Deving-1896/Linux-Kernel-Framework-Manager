import hashlib, json, unittest
from datetime import datetime, timezone
from lkfm.providers.grype_db_attestation import verify_grype_database_publisher_statement

class GrypeDatabasePublisherStatementTests(unittest.TestCase):
    archive = b"exact database archive bytes"
    signer = "sha256:" + "a" * 64
    now = datetime(2026,12,17,12,0,tzinfo=timezone.utc)
    def manifest(self):
        return json.dumps({"schemaVersion":6,"built":"2026-12-16T10:00:00Z","checksum":"sha256:"+hashlib.sha256(self.archive).hexdigest(),"url":"https://grype.anchore.io/databases/v6/example.tar.zst","status":"active"},separators=(",",":")).encode()
    def statement(self, **updates):
        m=self.manifest()
        v={"schema_version":1,"purpose":"lkfm.grype-database-snapshot","publisher_identity":"example-approved-publisher","manifest_sha256":"sha256:"+hashlib.sha256(m).hexdigest(),"archive_sha256":"sha256:"+hashlib.sha256(self.archive).hexdigest(),"database_id":"grype-db-v6","schema_version_upstream":6,"built":"2026-12-16T10:00:00Z","issued_at":"2026-12-17T11:00:00Z","signer_fingerprint":self.signer,"signature":"test-signature"}
        v.update(updates); return v
    def verifier(self,payload,fingerprint,signature):
        return fingerprint==self.signer and signature=="test-signature" and bool(payload)
    def verify(self,statement=None):
        return verify_grype_database_publisher_statement(self.manifest(),self.archive,statement or self.statement(),signature_verifier=self.verifier,trusted_publishers={self.signer:"example-approved-publisher"},now=self.now)
    def test_valid_exact_byte_binding(self):
        r=self.verify(); self.assertEqual(r["status"],"verified"); self.assertEqual(r["identity_pin_source"],"independently_provisioned")
    def test_unpinned_signer_denied(self):
        with self.assertRaises(PermissionError):
            verify_grype_database_publisher_statement(self.manifest(),self.archive,self.statement(),signature_verifier=self.verifier,trusted_publishers={},now=self.now)
    def test_identity_substitution_denied(self):
        with self.assertRaises(PermissionError): self.verify(self.statement(publisher_identity="attacker"))
    def test_archive_substitution_rejected(self):
        with self.assertRaises(ValueError):
            verify_grype_database_publisher_statement(self.manifest(),self.archive+b"x",self.statement(),signature_verifier=self.verifier,trusted_publishers={self.signer:"example-approved-publisher"},now=self.now)
    def test_stale_statement_rejected(self):
        with self.assertRaises(ValueError): self.verify(self.statement(issued_at="2026-12-01T00:00:00Z"))
    def test_future_statement_rejected(self):
        with self.assertRaises(ValueError): self.verify(self.statement(issued_at="2026-12-18T00:00:00Z"))
    def test_invalid_signature_denied(self):
        with self.assertRaises(PermissionError): self.verify(self.statement(signature="invalid"))
    def test_extra_or_missing_fields_rejected(self):
        with self.assertRaises(ValueError): self.verify(self.statement(extra="x"))
        v=self.statement(); del v["signature"]
        with self.assertRaises(ValueError): self.verify(v)

if __name__=="__main__": unittest.main()
