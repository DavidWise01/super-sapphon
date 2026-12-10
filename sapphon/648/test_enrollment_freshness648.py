"""SAPPHON-648: 8 durable enrollment + one-use freshness controls."""
import copy
import tempfile
import unittest
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from dual_highwater614 import H,Hold,raw
from external_custodian646 import fixture_sign
from enrollment_freshness648 import Enrollment648,fixture_response

IDENTITY="fixture-custodian-648"
OPERATOR="not-independent-fixture"
ENDPOINT="https://custodian.example.org/sapphon/647/evidence.json"
CHECKPOINT="a"*64
NONCE="external-fresh-648-challenge-001"

class Enrollment648Tests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path=Path(self.tmp.name)/"enrollment.db"
        self.key=Ed25519PrivateKey.generate()
        self.e=fixture_sign(self.key,IDENTITY,CHECKPOINT,OPERATOR)
        self.tip=H(raw(self.e))
        self.response=fixture_response(self.key,IDENTITY,OPERATOR,ENDPOINT,NONCE,self.e)
        self.store=self.make()
        self.addCleanup(lambda:self.store.close() if self.store is not None else None)

    def make(self,key=None,tip=None,operator=None):
        return Enrollment648(self.path,IDENTITY,operator or OPERATOR,ENDPOINT,
                   (key or self.key).public_key(),CHECKPOINT,tip or self.tip)

    def consume(self,**kwargs):
        d=dict(nonce=NONCE,evidence=self.e,signed_response=self.response,current_trusted_tip=self.tip)
        d.update(kwargs)
        return self.store.consume(**d)

    def test_301_signed_freshness_consumed_once(self):
        self.assertEqual(self.consume()["independent_finality"],"HOLD")

    def test_302_same_nonce_after_restart_denied(self):
        self.consume()
        self.store.close();self.store=self.make()
        with self.assertRaisesRegex(Hold,"replay"):self.consume()

    def test_303_enrollment_key_substitution_denied(self):
        self.store.close();self.store=None
        with self.assertRaisesRegex(Hold,"enrollment substitution"):
            self.make(key=Ed25519PrivateKey.generate())
        self.store=self.make()

    def test_304_stale_highwater_enrollment_denied(self):
        self.store.close();self.store=None
        with self.assertRaisesRegex(Hold,"stale highwater"):
            self.make(tip="f"*64)
        self.store=self.make()

    def test_305_wrong_challenge_nonce_denied(self):
        with self.assertRaisesRegex(Hold,"challenge mismatch"):
            self.consume(nonce="external-fresh-648-challenge-002")

    def test_306_signature_substitution_denied(self):
        altered=copy.deepcopy(self.response);altered["signature"]="AA=="
        with self.assertRaisesRegex(Hold,"signature invalid"):
            self.consume(signed_response=altered)

    def test_307_runtime_highwater_rollback_denied(self):
        with self.assertRaisesRegex(Hold,"changed since enrollment"):
            self.consume(current_trusted_tip="f"*64)

    def test_308_operator_substitution_denied(self):
        self.store.close();self.store=None
        with self.assertRaisesRegex(Hold,"enrollment substitution"):
            self.make(operator="other-operator")
        self.store=self.make()

if __name__=="__main__":unittest.main(verbosity=2)
