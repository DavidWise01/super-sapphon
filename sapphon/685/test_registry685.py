"""SAPPHON-685: eight durable one-use witness registry controls."""
import unittest
from dual_highwater614 import Hold
from checkpoint676 import GENESIS
from test_witness684 import Witness684Tests
from registry685 import WitnessRegistry685

N1="sapphon685-witness-observation-001"
N2="sapphon685-witness-observation-002"

class Registry685Tests(unittest.TestCase):
    def setUp(self):
        self.fx=Witness684Tests("test_589_postcommit_restart_signed_ack_witness")
        self.fx.setUp();self.addCleanup(self.fx.doCleanups)
        self.tip=self.fx.committed()
        self.request=self.fx.request(self.tip)
        self.path=self.fx.fx.path.parent/"witness_registry685.db"
        self.ledger=WitnessRegistry685(self.path)
        self.addCleanup(self.ledger.close)
    def restart(self):
        self.ledger.close();self.ledger=WitnessRegistry685(self.path)
    def observe(self,nonce=N1,expected=GENESIS,request=None):
        return self.ledger.observe(request or self.request,nonce,expected)
    def test_597_first_exact_signed_witness_observation(self):
        result=self.observe()
        self.assertEqual(self.ledger.audit(result["tip"])["count"],1)
    def test_598_restart_preserves_witness_highwater(self):
        result=self.observe();self.restart()
        self.assertEqual(self.ledger.audit(result["tip"])["count"],1)
    def test_599_nonce_replay_cross_session_denied(self):
        result=self.observe();self.restart()
        with self.assertRaisesRegex(Hold,"nonce replay"):
            self.observe(expected=result["tip"])
    def test_600_distinct_nonce_same_highwater_denied(self):
        result=self.observe()
        with self.assertRaisesRegex(Hold,"already observed"):
            self.observe(N2,result["tip"])
    def test_601_stale_registry_tip_denied(self):
        self.observe()
        with self.assertRaisesRegex(Hold,"trusted registry highwater mismatch"):
            self.observe(N2,GENESIS)
    def test_602_substituted_signed_ack_denied(self):
        request=dict(self.request,expected_signature_b64="MA==" )
        with self.assertRaises(Hold):self.observe(request=request)
        self.assertEqual(self.ledger.audit()["count"],0)
    def test_603_retained_observation_mutation_denied(self):
        result=self.observe()
        self.ledger.db.execute("UPDATE observations SET anchor_sha=? WHERE ordinal=1",("f"*64,))
        with self.assertRaisesRegex(Hold,"commitment altered"):
            self.ledger.audit(result["tip"])
    def test_604_deleted_observation_detected_by_pinned_tip(self):
        result=self.observe()
        self.ledger.db.execute("DELETE FROM observations WHERE ordinal=1")
        with self.assertRaisesRegex(Hold,"trusted registry highwater mismatch"):
            self.ledger.audit(result["tip"])
if __name__=="__main__":unittest.main(verbosity=2)
