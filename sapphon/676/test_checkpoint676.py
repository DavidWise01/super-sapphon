"""SAPPHON-676: eight local signed-checkpoint adversarial controls."""
import base64,json,unittest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from dual_highwater614 import H,Hold,raw,pub_bytes
from test_witness675 import Witness675Tests
from checkpoint676 import make_checkpoint,verify_checkpoint,GENESIS

class Checkpoint676Tests(unittest.TestCase):
    def setUp(self):
        self.fx=Witness675Tests("test_517_fresh_interpreter_exact_readback")
        self.fx.setUp();self.addCleanup(self.fx.doCleanups)
        self.pin=self.fx.admitted()
        self.signer=Ed25519PrivateKey.generate()
        self.public=pub_bytes(self.signer.public_key())
        self.path=self.fx.fx.path.parent/"checkpoint676.json"
        self.checkpoint=make_checkpoint(self.pin,self.signer)
        self.save()
    def save(self):
        self.path.write_bytes(raw(self.checkpoint))
        self.digest=H(self.path.read_bytes())
    def verify(self,**overrides):
        kwargs={"path":self.fx.fx.path,"pin":self.pin,"checkpoint_path":self.path,
                "trusted_public":self.public,"trusted_digest":self.digest}
        kwargs.update(overrides)
        return verify_checkpoint(**kwargs)
    def test_525_signed_checkpoint_exact_original(self):
        self.assertEqual(self.verify()["original_sha"],
                         H(base64.b64decode(self.pin["original_b64"])))
    def test_526_checkpoint_bytes_changed_denied(self):
        self.path.write_bytes(self.path.read_bytes()+b" ")
        with self.assertRaisesRegex(Hold,"digest mismatch"):self.verify()
    def test_527_substituted_signing_key_denied(self):
        other=Ed25519PrivateKey.generate()
        self.checkpoint=make_checkpoint(self.pin,other);self.save()
        with self.assertRaisesRegex(Hold,"public key mismatch"):self.verify()
    def test_528_signature_tampering_denied(self):
        self.checkpoint["signature"]=base64.b64encode(b"0"*64).decode();self.save()
        with self.assertRaisesRegex(Hold,"invalid signed checkpoint"):self.verify()
    def test_529_stale_checkpoint_digest_denied(self):
        self.assertNotEqual(self.digest,"f"*64)
        with self.assertRaisesRegex(Hold,"digest mismatch"):
            self.verify(trusted_digest="f"*64)
    def test_530_wrong_expected_sequence_denied(self):
        with self.assertRaisesRegex(Hold,"rollback"):
            self.verify(expected_sequence=2,expected_previous="a"*64)
    def test_531_signed_highwater_substitution_denied(self):
        altered=dict(self.pin);altered["highwater"]="f"*64
        with self.assertRaisesRegex(Hold,"signed original/highwater mismatch"):
            self.verify(pin=altered)
    def test_532_competing_signed_history_denied(self):
        other=dict(self.pin);other["commitment"]="f"*64
        competing=make_checkpoint(other,self.signer)
        self.path.write_bytes(raw(competing))
        with self.assertRaisesRegex(Hold,"digest mismatch"):
            self.verify()
if __name__=="__main__":unittest.main(verbosity=2)
