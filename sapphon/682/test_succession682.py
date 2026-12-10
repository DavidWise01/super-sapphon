"""SAPPHON-682: eight signed one-use anchor acknowledgement controls."""
import unittest,base64
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from dual_highwater614 import Hold,raw,pub_bytes
from checkpoint676 import GENESIS
from test_anchor681 import Anchor681Tests
from succession682 import AnchorSuccession682,signed_ack

NONCE="sapphon682-acknowledgment-once-001"
OTHER="sapphon682-acknowledgment-once-002"

class Succession682Tests(unittest.TestCase):
    def setUp(self):
        self.fx=Anchor681Tests("test_565_fresh_process_anchor_readback")
        self.fx.setUp();self.addCleanup(self.fx.doCleanups)
        self.path=self.fx.anchor_path.parent/"succession682.db"
        self.ledger=AnchorSuccession682(self.path)
        self.addCleanup(self.ledger.close)
        self.signer=Ed25519PrivateKey.generate()
        self.public=pub_bytes(self.signer.public_key())
        self.request=self.fx.request()
    def restart(self):
        self.ledger.close()
        self.ledger=AnchorSuccession682(self.path)
    def ack(self,nonce=NONCE,prev=GENESIS,seq=1):
        return signed_ack(self.request,nonce,prev,seq,self.signer)
    def admit(self,ack=None,tip=GENESIS,public=None):
        return self.ledger.admit(self.request,ack or self.ack(),
                       public if public is not None else self.public,tip)
    def test_573_first_signed_anchor_ack(self):
        result=self.admit()
        self.assertEqual(self.ledger.audit(result["tip"])["count"],1)
    def test_574_reopen_retains_one_use_ack(self):
        first=self.admit();self.restart()
        self.assertEqual(self.ledger.audit(first["tip"])["count"],1)
    def test_575_cross_session_nonce_replay_denied(self):
        first=self.admit();self.restart()
        with self.assertRaisesRegex(Hold,"replay"):self.admit(tip=first["tip"])
    def test_576_different_nonce_same_signed_anchor_denied(self):
        first=self.admit()
        with self.assertRaisesRegex(Hold,"already acknowledged"):
            self.admit(self.ack(OTHER),first["tip"])
    def test_577_competing_predecessor_denied(self):
        with self.assertRaisesRegex(Hold,"competing predecessor"):
            self.admit(self.ack(prev="f"*64))
        self.assertEqual(self.ledger.audit()["count"],0)
    def test_578_substituted_acknowledgment_key_denied(self):
        other=Ed25519PrivateKey.generate()
        with self.assertRaisesRegex(Hold,"signature invalid"):
            self.admit(public=pub_bytes(other.public_key()))
    def test_579_retained_signature_mutation_denied(self):
        first=self.admit()
        self.ledger.db.execute("UPDATE receipts SET signature=? WHERE sequence=1",(b"0"*64,))
        with self.assertRaisesRegex(Hold,"signature altered"):self.ledger.audit(first["tip"])
    def test_580_deleted_receipt_external_highwater_denied(self):
        first=self.admit()
        self.ledger.db.execute("DELETE FROM receipts WHERE sequence=1")
        with self.assertRaisesRegex(Hold,"trusted highwater rollback"):
            self.ledger.audit(first["tip"])

if __name__=="__main__":unittest.main(verbosity=2)
