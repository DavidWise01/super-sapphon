"""SAPPHON-644: eight public digest/source negative and positive cases."""
import copy,json,unittest
from test_hosted_bundle643 import Hosted643Tests
from public_bundle644 import pack,unpack,validate,PATH,DOMAIN
from dual_highwater614 import H,Hold,raw

class Public644Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        Hosted643Tests.setUpClass()
        cls.bundle=pack(Hosted643Tests.data)
        cls.digest=H(cls.bundle)
    @classmethod
    def tearDownClass(cls):
        Hosted643Tests.tearDownClass()

    def verify(self,data,sha=None,run="12345",head="a"*40):
        return validate(data,sha or self.digest,run,head)

    def test_269_public_exact_manifest(self):
        self.assertEqual(self.verify(self.bundle)["status"],"HOSTED_BYTES_CRYPTOGRAPHICALLY_VALID")
    def test_270_public_digest_substitution(self):
        with self.assertRaisesRegex(Hold,"pinned digest"):
            self.verify(self.bundle,"0"*64)
    def test_271_public_bundle_bytes_altered(self):
        with self.assertRaisesRegex(Hold,"pinned digest"):
            self.verify(self.bundle+b"x")
    def test_272_public_head_sha_substitution(self):
        with self.assertRaisesRegex(Hold,"source identity"):
            self.verify(self.bundle,head="b"*40)
    def test_273_public_run_id_substitution(self):
        with self.assertRaisesRegex(Hold,"source identity"):
            self.verify(self.bundle,run="54321")
    def test_274_public_missing_witness(self):
        wrong=unpack(self.bundle)
        del wrong["witness_b.json"]
        with self.assertRaisesRegex(Hold,"missing public"):
            pack(wrong)
    def test_275_public_canonical_roundtrip(self):
        self.assertEqual(pack(unpack(self.bundle)),self.bundle)
    def test_276_public_unsigned_manifest_rejected(self):
        wrong=unpack(self.bundle)
        publication=json.loads(wrong["publication.json"])
        publication["signature"]="AA=="
        wrong["publication.json"]=raw(publication)
        altered=pack(wrong)
        with self.assertRaises(Hold):self.verify(altered,H(altered))

if __name__=="__main__":unittest.main(verbosity=2)
