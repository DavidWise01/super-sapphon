"""Eight SAPPHON-678 one-use challenge and cross-session controls."""
import unittest
from dual_highwater614 import Hold
from checkpoint676 import make_checkpoint,GENESIS
from test_checkpoint676 import Checkpoint676Tests
from consumption678 import Consumption678

CH1="sapphon678-once-challenge-001"
CH2="sapphon678-once-challenge-002"

class Consumption678Tests(unittest.TestCase):
    def setUp(self):
        self.fx=Checkpoint676Tests("test_525_signed_checkpoint_exact_original")
        self.fx.setUp();self.addCleanup(self.fx.doCleanups)
        self.path=self.fx.path.parent/"consumptions678.db"
        self.ledger=Consumption678(self.path)
        self.addCleanup(self.ledger.close)
    def restart(self):
        self.ledger.close();self.ledger=Consumption678(self.path)
    def admit(self,challenge=CH1,seq=1,previous=GENESIS,tip=GENESIS):
        return self.ledger.admit_once(challenge,self.fx.fx.fx.path,self.fx.pin,
            self.fx.path,self.fx.public,self.fx.digest,tip,seq,previous)
    def advance(self,tip):
        self.fx.checkpoint=make_checkpoint(self.fx.pin,self.fx.signer,2,tip)
        self.fx.save()
    def test_541_atomic_first_pin_and_challenge(self):
        result=self.admit()
        self.assertEqual(self.ledger.audit(result["tip"])["sequence"],1)
        self.assertEqual(self.ledger.db.execute("SELECT count(*) FROM consumptions").fetchone()[0],1)
    def test_542_challenge_replay_after_restart_denied(self):
        first=self.admit();self.restart()
        with self.assertRaisesRegex(Hold,"challenge replay"):
            self.admit(tip=first["tip"])
    def test_543_different_challenge_same_checkpoint_denied(self):
        first=self.admit()
        with self.assertRaisesRegex(Hold,"stale"):
            self.admit(CH2,tip=first["tip"])
    def test_544_distinct_second_challenge_success(self):
        first=self.admit();self.advance(first["tip"]);self.restart()
        second=self.admit(CH2,2,first["tip"],first["tip"])
        self.assertEqual(self.ledger.audit(second["tip"])["sequence"],2)
    def test_545_reused_challenge_on_valid_successor_denied(self):
        first=self.admit();self.advance(first["tip"])
        with self.assertRaisesRegex(Hold,"challenge replay"):
            self.admit(CH1,2,first["tip"],first["tip"])
    def test_546_competing_predecessor_denied(self):
        first=self.admit();self.advance("f"*64)
        with self.assertRaisesRegex(Hold,"competing predecessor"):
            self.admit(CH2,2,"f"*64,first["tip"])
    def test_547_consumption_row_mutation_denied(self):
        first=self.admit()
        self.ledger.db.execute("UPDATE consumptions SET consumption_sha=? WHERE seq=1",("f"*64,))
        with self.assertRaisesRegex(Hold,"commitment altered"):
            self.ledger.audit(first["tip"])
    def test_548_orphan_pin_detected_and_transaction_closed(self):
        first=self.admit()
        self.ledger.db.execute("DELETE FROM consumptions WHERE seq=1")
        with self.assertRaisesRegex(Hold,"cardinality mismatch"):
            self.ledger.audit(first["tip"])
        self.assertFalse(self.ledger.db.in_transaction)
if __name__=="__main__":unittest.main(verbosity=2)
