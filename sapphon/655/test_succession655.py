"""SAPPHON-655: eight historical witness succession adversarial controls."""
from test_consumption654 import Consumption654Tests,T1
from consumption654 import Consumption654
from succession655 import Succession655,sign_fixture
from checkpoint619 import GENESIS
from dual_highwater614 import H,Hold,raw
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

C1="custodian-655-fresh-challenge-001"
C2="custodian-655-fresh-challenge-002"

class Succession655Tests(Consumption654Tests):
    def setUp(self):
        super().setUp()
        if not self._testMethodName.startswith("test_3") or int(self._testMethodName[5:8])<357:
            return
        self.submit()
        self.rec=self.first()
        self.witness=Ed25519PrivateKey.generate()
        self.chain_path=self.root/"succession-655.db"
        self.chain=Succession655(self.chain_path,self.reg,self.witness.public_key(),self.expected_admission_sha())
        self.addCleanup(lambda:self.chain.close() if self.chain else None)
    def append(self,challenge=C1,record=None,predecessor=None,rtip=None,rseq=1):
        seq,prior=self.chain.latest()
        if predecessor is None:predecessor=prior
        if rtip is None:rtip=self.rec["highwater"]
        if record is None:
            record=sign_fixture(self.witness,seq+1,challenge,predecessor,rtip,rseq,self.expected_admission_sha())
        return self.chain.append(challenge,record,prior,rtip,rseq)
    def restart_chain(self):
        self.chain.close()
        self.chain=Succession655(self.chain_path,self.reg,self.witness.public_key(),self.expected_admission_sha())
    def test_357_two_signed_successors(self):
        a=self.append(C1);b=self.append(C2)
        self.assertEqual((a["sequence"],b["sequence"]),(1,2))
    def test_358_restart_exact_retained_tip(self):
        a=self.append();self.restart_chain()
        self.assertEqual(self.chain.recover(1,a["tip"],self.rec["highwater"])["tip"],a["tip"])
    def test_359_repeat_challenge_denied(self):
        self.append()
        with self.assertRaises(Hold):self.append(C1)
    def test_360_competing_predecessor_denied(self):
        self.append()
        with self.assertRaisesRegex(Hold,"ancestry mismatch"):
            self.append(C2,predecessor=GENESIS)
    def test_361_forged_reconciliation_checkpoint_denied(self):
        with self.assertRaisesRegex(Hold,"rollback or competing"):
            self.append(rtip="f"*64)
    def test_362_wrong_witness_key_on_reopen_denied(self):
        self.chain.close();self.chain=None
        with self.assertRaisesRegex(Hold,"witness substitution"):
            Succession655(self.chain_path,self.reg,Ed25519PrivateKey.generate().public_key(),self.expected_admission_sha())
        self.restart_chain_from_closed()
    def restart_chain_from_closed(self):
        self.chain=Succession655(self.chain_path,self.reg,self.witness.public_key(),self.expected_admission_sha())
    def test_363_tampered_historical_signed_bytes_denied(self):
        self.append()
        self.chain.db.execute("UPDATE observations SET original=? WHERE sequence=1",(b"{}",))
        with self.assertRaises(Hold):self.chain.latest()
    def test_364_restored_old_retained_tip_denied(self):
        first=self.append(C1);self.append(C2)
        self.restart_chain()
        with self.assertRaisesRegex(Hold,"highwater mismatch"):
            self.chain.recover(1,first["tip"],self.rec["highwater"])
def load_tests(loader,tests,pattern):
    return loader.loadTestsFromTestCase(Succession655Tests)
if __name__=="__main__":
    import unittest
    unittest.main(verbosity=2)
