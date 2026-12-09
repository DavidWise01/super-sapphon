"""SAPPHON-635: inherited 196 controls plus 8 signed-pin boundary cases."""
import copy
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from test_custody_challenge634 import Custody634Tests,Q1,Q2
from custody_challenge634 import sign_request
from retained_pin635 import PinnedCustody635,sign_pin
from dual_highwater614 import H,Hold,raw
from checkpoint619 import GENESIS

class Custody635Tests(Custody634Tests):
    def setUp(self):
        super().setUp()
        self.pin_key=Ed25519PrivateKey.generate()
        self.pin=sign_pin(self.pin_key,"retained-custody-635",0,GENESIS)
        self.guard=PinnedCustody635(self.service634,self.pin_key.public_key(),
                                    "retained-custody-635")

    def ask635(self,nonce=Q1,previous=None,pin=None):
        tip=self.current633
        prior=GENESIS if previous is None else H(raw(previous))
        sequence=1  # signed 633 source ordinal remains 1; 634 response sequence advances
        signature=sign_request(self.client634,nonce,sequence,tip,prior)
        return self.guard.respond(self.pin if pin is None else pin,nonce,
                sequence,tip,signature,previous,
                original_journal=self.f632)

    def anchor(self,result):
        # Simulates a separately retained authority's signed acknowledgment.
        candidate=result["pin_pending"]
        self.pin=sign_pin(self.pin_key,"retained-custody-635",
                          candidate["sequence"],candidate["tip"])

    def test_197_signed_genesis_pin_required(self):
        self.ready634()
        with self.assertRaisesRegex(Hold,"retained pin required"):
            self.ask635(pin={})

    def test_198_signed_genesis_admits(self):
        self.ready634()
        result=self.ask635()
        self.assertFalse(result["pin_acknowledged"])
        self.assertEqual(result["pin_pending"]["sequence"],1)

    def test_199_omitted_predecessor_fails_after_anchor(self):
        self.ready634();a=self.ask635();self.anchor(a)
        with self.assertRaisesRegex(Hold,"predecessor required"):
            self.ask635(Q2)

    def test_200_forged_pin_rejected(self):
        self.ready634();bad=copy.deepcopy(self.pin);bad["signature"]="AA=="
        with self.assertRaisesRegex(Hold,"signature invalid"):
            self.ask635(pin=bad)

    def test_201_cross_session_retained_pin_successor(self):
        self.ready634();a=self.ask635();self.anchor(a)
        self.restart634()
        self.guard=PinnedCustody635(self.service634,self.pin_key.public_key(),
                                    "retained-custody-635")
        b=self.ask635(Q2,a["receipt"])
        self.assertEqual(b["pin_pending"]["sequence"],2)

    def test_202_old_genesis_pin_refuses_committed_local_state(self):
        self.ready634();self.ask635()
        with self.assertRaisesRegex(Hold,"diverged"):
            self.ask635(Q2)

    def test_203_pin_ahead_of_local_journal_refuses(self):
        self.ready634()
        advanced=sign_pin(self.pin_key,"retained-custody-635",1,"a"*64)
        with self.assertRaisesRegex(Hold,"diverged"):
            self.ask635(pin=advanced)

    def test_204_unacknowledged_commit_fails_closed(self):
        self.ready634();self.ask635()
        with self.assertRaisesRegex(Hold,"unanchored commit"):
            self.ask635(Q2)

def load_tests(loader,tests,pattern):
    return loader.loadTestsFromTestCase(Custody635Tests)

if __name__=="__main__":
    import unittest
    unittest.main(verbosity=2)
