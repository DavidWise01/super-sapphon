"""SAPPHON-645: eight additional adversarial source-pin tests."""
import unittest,copy
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from test_hosted_bundle643 import Hosted643Tests
from public_bundle644 import pack
from public_checkpoint645 import sign_checkpoint,verify_checkpoint,validate_source,URL,COMMIT,DIGEST
from dual_highwater614 import Hold

class Public645Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        Hosted643Tests.setUpClass()
        cls.blob=pack(Hosted643Tests.data)
        # Public SAPPHON-644 is a fixed independent reference; these
        # fixtures were signed in another test run and have a different digest.
        # Negative tests use the real pinned source and therefore must fail
        # before a checkpoint can be created.
        cls.key=Ed25519PrivateKey.generate()
    @classmethod
    def tearDownClass(cls):
        Hosted643Tests.tearDownClass()

    def test_277_reject_another_valid_signed_bundle(self):
        with self.assertRaisesRegex(Hold,"pinned digest"):
            validate_source(self.blob)
    def test_278_reject_substituted_commit(self):
        with self.assertRaisesRegex(Hold,"source pin"):
            validate_source(self.blob,source_commit="a"*40)
    def test_279_reject_unpinned_branch(self):
        with self.assertRaisesRegex(Hold,"source pin"):
            validate_source(self.blob,source_url=URL.replace(COMMIT,"main"))
    def test_280_reject_substituted_sha256(self):
        with self.assertRaisesRegex(Hold,"source pin"):
            validate_source(self.blob,source_sha256="0"*64)
    def test_281_refuse_forged_checkpoint_without_source(self):
        with self.assertRaises(Hold):
            verify_checkpoint({"body":{},"signature":"AA=="},self.key.public_key(),self.blob)
    def test_282_refuse_to_sign_unpinned_source(self):
        with self.assertRaisesRegex(Hold,"pinned digest"):
            sign_checkpoint(self.key,self.blob)
    def test_283_reject_missing_checkpoint(self):
        with self.assertRaisesRegex(Hold,"authenticated checkpoint"):
            verify_checkpoint(None,self.key.public_key(),self.blob)
    def test_284_reject_competing_checkpoint_digest(self):
        with self.assertRaises(Hold):
            verify_checkpoint({"body":{"domain":"bad"},"signature":"AA=="},self.key.public_key(),self.blob,"f"*64)

if __name__=="__main__":
    unittest.main(verbosity=2)
