"""SAPPHON-647: 8 remote-custodian transport & enrollment boundary cases."""
import unittest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from dual_highwater614 import Hold,H,raw
from external_custodian646 import fixture_sign
from live_custodian647 import evaluate,validate_endpoint,retrieve_exact

URL="https://custodian.example.org/sapphon/647/evidence.json"
ID="test-operator-647"
ORG="example.org-simulated"
CP="a"*64

class External647Tests(unittest.TestCase):
    def setUp(self):
        self.key=Ed25519PrivateKey.generate()
        self.evidence=fixture_sign(self.key,ID,CP,ORG)
        self.bytes=raw(self.evidence)
        self.tip=H(self.bytes)
        self.kw=dict(endpoint=URL,public=self.key.public_key(),identity=ID,
                     operator=ORG,checkpoint_digest=CP,
                     trusted_external_tip=self.tip,transport=lambda u:self.bytes)

    def test_293_transport_fixture_matches_enrolled_evidence(self):
        r=evaluate(**self.kw)
        self.assertTrue(r["evidence_verified"])
        self.assertEqual(r["independent_finality"],"HOLD")

    def test_294_no_out_of_band_enrollment_denied(self):
        with self.assertRaisesRegex(Hold,"out-of-band"):
            evaluate(**{**self.kw,"public":None})

    def test_295_no_independent_highwater_denied(self):
        with self.assertRaisesRegex(Hold,"out-of-band retained"):
            evaluate(**{**self.kw,"trusted_external_tip":None})

    def test_296_github_custodian_origin_denied(self):
        with self.assertRaisesRegex(Hold,"not separate"):
            evaluate(**{**self.kw,"endpoint":"https://github.com/sapphon/647/evidence.json"})

    def test_297_plain_http_denied(self):
        with self.assertRaisesRegex(Hold,"requires HTTPS"):
            evaluate(**{**self.kw,"endpoint":URL.replace("https:","http:")})

    def test_298_empty_remote_response_denied(self):
        with self.assertRaisesRegex(Hold,"missing or oversized"):
            evaluate(**{**self.kw,"transport":lambda u:b""})

    def test_299_signed_fork_denied_against_trusted_external_tip(self):
        with self.assertRaisesRegex(Hold,"highwater mismatch"):
            evaluate(**{**self.kw,"trusted_external_tip":"f"*64})

    def test_300_wrong_operator_identity_denied(self):
        with self.assertRaisesRegex(Hold,"identity, source or ancestry"):
            evaluate(**{**self.kw,"operator":"substituted-domain"})

if __name__=="__main__":
    unittest.main(verbosity=2)
