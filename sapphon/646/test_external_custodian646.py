"""SAPPHON-646 — eight model-only external custodian trust-boundary tests."""
import copy
import unittest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from dual_highwater614 import H,Hold,raw
from checkpoint619 import GENESIS
from external_custodian646 import verify_evidence,fixture_sign

CP="a"*64
IDENTITY="external-witness-test"
OPERATOR="external-fixture-not-validated"

class Custodian646Tests(unittest.TestCase):
    def setUp(self):
        self.key=Ed25519PrivateKey.generate()
        self.e=fixture_sign(self.key,IDENTITY,CP,OPERATOR)
        self.tip=H(raw(self.e))
    def check(self,**kwargs):
        d=dict(evidence=self.e,enrolled_public=self.key.public_key(),
               enrolled_identity=IDENTITY,enrolled_operator=OPERATOR,
               checkpoint645_digest=CP,trusted_highwater=self.tip)
        d.update(kwargs)
        return verify_evidence(**d)

    def test_285_model_signature_and_exact_highwater(self):
        self.assertEqual(self.check(),self.tip)

    def test_286_missing_out_of_band_highwater_denied(self):
        with self.assertRaisesRegex(Hold,"independently enrolled"):
            self.check(trusted_highwater=None)

    def test_287_external_public_key_substitution_denied(self):
        with self.assertRaises(Hold):
            self.check(enrolled_public=Ed25519PrivateKey.generate().public_key())

    def test_288_external_highwater_rollback_denied(self):
        with self.assertRaisesRegex(Hold,"highwater mismatch"):
            self.check(trusted_highwater="f"*64)

    def test_289_competing_source_checkpoint_denied(self):
        with self.assertRaisesRegex(Hold,"identity, source or ancestry"):
            self.check(checkpoint645_digest="b"*64)

    def test_290_operator_identity_substitution_denied(self):
        with self.assertRaisesRegex(Hold,"identity, source or ancestry"):
            self.check(enrolled_operator="different-operator")

    def test_291_altered_custodian_signature_denied(self):
        forged=copy.deepcopy(self.e);forged["signature"]="AA=="
        with self.assertRaisesRegex(Hold,"signature invalid"):
            self.check(evidence=forged)

    def test_292_non_immediate_succession_denied(self):
        with self.assertRaisesRegex(Hold,"identity, source or ancestry"):
            self.check(sequence=2,previous=self.tip)

if __name__=="__main__":
    unittest.main(verbosity=2)
