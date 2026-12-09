"""SAPPHON-638: 220 inherited controls plus 8 one-use witness cases."""
import copy
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from test_witness_highwater637 import Custody637Tests
from witness_succession638 import Succession638,sign_challenge
from dual_highwater614 import Hold
from checkpoint619 import GENESIS

NONCE1="witness-succession-638-0001"
NONCE2="witness-succession-638-0002"

class Custody638Tests(Custody637Tests):
    def ready638(self):
        self.ready637()
        self.challenger638=Ed25519PrivateKey.generate()
        self.signer638=Ed25519PrivateKey.generate()
        self.db638=self.root/"succession-638.db"
        self.s638=Succession638(self.db638,"retained-custody-635",
                   self.signer638,self.challenger638.public_key(),self.witness637)
        self.addCleanup(lambda:self.s638.close() if self.s638 is not None else None)

    def first638(self):
        self.ready638()
        r=self.ask635()
        a=self.ack.acknowledge(self.pin,r["receipt"],self.f632)
        w=self.witness637.witness(a["pin"])
        sig=sign_challenge(self.challenger638,"retained-custody-635",1,NONCE1,w["digest"],GENESIS)
        return w,sig

    def test_221_exact_original_witness_consumed(self):
        w,sig=self.first638()
        got=self.s638.consume(NONCE1,1,w["witness"],None,sig)
        self.assertEqual(got["sequence"],1)
        self.assertEqual(self.s638.latest()[1],got["tip"])

    def test_222_replay_nonce_after_restart_denied(self):
        w,sig=self.first638()
        self.s638.consume(NONCE1,1,w["witness"],None,sig)
        self.s638.close();self.s638=None
        self.s638=Succession638(self.db638,"retained-custody-635",
                  self.signer638,self.challenger638.public_key(),self.witness637)
        with self.assertRaisesRegex(Hold,"predecessor"):
            self.s638.consume(NONCE1,1,w["witness"],None,sig)

    def test_223_forged_challenge_signature_denied(self):
        w,_=self.first638()
        with self.assertRaisesRegex(Hold,"signature invalid"):
            self.s638.consume(NONCE1,1,w["witness"],None,"AA==")
        self.assertEqual(self.s638.latest()[0],0)

    def test_224_wrong_signed_nonce_denied(self):
        w,sig=self.first638()
        with self.assertRaisesRegex(Hold,"signature invalid"):
            self.s638.consume(NONCE2,1,w["witness"],None,sig)

    def test_225_out_of_order_witness_sequence_refused(self):
        w,sig=self.first638()
        with self.assertRaisesRegex(Hold,"witness sequence mismatch"):
            self.s638.consume(NONCE1,2,w["witness"],None,sig)

    def test_226_tampered_witness_record_denied(self):
        w,sig=self.first638()
        bad=copy.deepcopy(w["witness"]);bad["body"]["sequence"]=2
        with self.assertRaises(Hold):
            self.s638.consume(NONCE1,1,bad,None,sig)

    def test_227_dual_local_rollback_refused(self):
        w,sig=self.first638()
        self.service634.db.execute("DELETE FROM consumed")
        self.ack.db.execute("DELETE FROM acknowledged")
        with self.assertRaisesRegex(Hold,"authority rollback"):
            self.s638.consume(NONCE1,1,w["witness"],None,sig)
        self.assertEqual(self.s638.latest()[0],0)

    def test_228_signing_key_substitution_refused_on_restart(self):
        w,sig=self.first638()
        self.s638.consume(NONCE1,1,w["witness"],None,sig)
        self.s638.close();self.s638=None
        with self.assertRaisesRegex(Hold,"enrollment"):
            Succession638(self.db638,"retained-custody-635",
                    Ed25519PrivateKey.generate(),self.challenger638.public_key(),self.witness637)
        self.s638=Succession638(self.db638,"retained-custody-635",
                    self.signer638,self.challenger638.public_key(),self.witness637)

def load_tests(loader,tests,pattern):
    return loader.loadTestsFromTestCase(Custody638Tests)

if __name__=="__main__":
    import unittest
    unittest.main(verbosity=2)
