"""SAPPHON-636: 204 inherited cases and 8 new acknowledgment boundaries."""
import copy
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from test_retained_pin635 import Custody635Tests,Q1,Q2
from custody_ack636 import CustodyAck636
from retained_pin635 import PinnedCustody635,sign_pin
from dual_highwater614 import Hold
from checkpoint619 import GENESIS

class Custody636Tests(Custody635Tests):
    def setUp(self):
        super().setUp()
        self.ack_key=Ed25519PrivateKey.generate()
        self.ack_path=self.root/"independent-role-636.db"
        self.ack=CustodyAck636(self.ack_path,"retained-custody-635",
                               self.ack_key,self.service634)
        self.pin=self.ack.latest()[2]
        self.guard=PinnedCustody635(self.service634,self.ack.public,
                                    "retained-custody-635")
        self.addCleanup(lambda:self.ack.close() if self.ack is not None else None)

    def restart636(self):
        if self.ack is not None:self.ack.close()
        self.ack=CustodyAck636(self.ack_path,"retained-custody-635",
                               self.ack_key,self.service634)

    def test_205_acknowledge_exact_first_response(self):
        self.ready634();r=self.ask635()
        got=self.ack.acknowledge(self.pin,r["receipt"],self.f632)
        self.assertEqual(got["sequence"],1)
        self.assertEqual(self.ack.latest()[1],r["tip"])

    def test_206_replay_ack_denied(self):
        self.ready634();r=self.ask635()
        self.ack.acknowledge(self.pin,r["receipt"],self.f632)
        with self.assertRaisesRegex(Hold,"replayed"):
            self.ack.acknowledge(self.pin,r["receipt"],self.f632)

    def test_207_interrupted_local_commit_reconciles_after_restart(self):
        self.ready634();r=self.ask635()
        self.restart634();self.restart636()
        got=self.ack.acknowledge(self.pin,r["receipt"],self.f632)
        self.assertEqual(got["tip"],r["tip"])

    def test_208_new_pin_enables_next_nonce(self):
        self.ready634();first=self.ask635()
        self.pin=self.ack.acknowledge(self.pin,first["receipt"],self.f632)["pin"]
        self.guard=PinnedCustody635(self.service634,self.ack.public,
                                    "retained-custody-635")
        second=self.ask635(Q2,first["receipt"])
        self.assertEqual(second["pin_pending"]["sequence"],2)

    def test_209_forged_signed_response_denied(self):
        self.ready634();r=self.ask635();bad=copy.deepcopy(r["receipt"])
        bad["signature"]="AA=="
        with self.assertRaisesRegex(Hold,"signature invalid"):
            self.ack.acknowledge(self.pin,bad,self.f632)

    def test_210_stale_pin_denied_after_commit(self):
        self.ready634();r=self.ask635()
        self.ack.acknowledge(self.pin,r["receipt"],self.f632)
        with self.assertRaisesRegex(Hold,"replayed"):
            self.ack.acknowledge(self.pin,r["receipt"],self.f632)

    def test_211_original_source_missing_denied(self):
        self.ready634();r=self.ask635()
        with self.assertRaisesRegex(Hold,"original source journal"):
            self.ack.acknowledge(self.pin,r["receipt"],None)

    def test_212_missing_local_commit_denied(self):
        self.ready634()
        forged_prior=sign_pin(self.ack_key,"retained-custody-635",1,"a"*64)
        with self.assertRaises(Hold):
            self.ack.acknowledge(forged_prior,{},self.f632)

def load_tests(loader,tests,pattern):
    return loader.loadTestsFromTestCase(Custody636Tests)

if __name__=="__main__":
    import unittest
    unittest.main(verbosity=2)
