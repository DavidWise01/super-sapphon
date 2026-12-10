"""SAPPHON-651: eight branch-audit and retained-highwater challenges."""
import sqlite3
from pathlib import Path
from test_recovery650 import Recovery650Tests,NONCE1,NONCE2
from challenge_succession649 import fixture_sign649
from custody_branches651 import qualify_branches
from dual_highwater614 import H,Hold,raw
from checkpoint619 import GENESIS

class Branch651Tests(Recovery650Tests):
    def check(self,paths,seq,tip,prior):
        return qualify_branches(self.parent,paths,seq,tip,prior)

    def test_325_exact_recovered_branch_accepted(self):
        result=self.write()
        got=self.check([self.succession_path],1,result["digest"],GENESIS)
        self.assertEqual(got["exact_receipt"],raw(self.signed(NONCE2,seq=2,prior=result["digest"])) if False else self.store.db.execute("SELECT record FROM receipts WHERE seq=1").fetchone()[0])

    def test_326_stale_branch_refused_against_retained_tip(self):
        first=self.write()
        other=self.root/"empty.db"
        from recovery650 import Recovery650
        candidate=Recovery650(other,self.parent);candidate.close()
        got=self.check([other,self.succession_path],1,first["digest"],GENESIS)
        self.assertEqual(got["refused_count"],1)

    def test_327_competing_valid_signed_fork_rejected(self):
        first=self.write()
        from recovery650 import Recovery650
        fork_path=self.root/"fork.db"
        fork=Recovery650(fork_path,self.parent)
        try:
            other="custodian-651-fork-challenge-001"
            signed=fixture_sign649(self.key,self.parent,other,1,GENESIS,self.evidence)
            fork.consume_interruptible(other,self.evidence,signed,self.external_tip,GENESIS)
        finally:fork.close()
        got=self.check([fork_path,self.succession_path],1,first["digest"],GENESIS)
        self.assertEqual(got["refused_count"],1)
        with self.assertRaisesRegex(Hold,"no unique"):
            self.check([fork_path],1,first["digest"],GENESIS)

    def test_328_forged_external_highwater_denied(self):
        self.write()
        with self.assertRaisesRegex(Hold,"no unique"):
            self.check([self.succession_path],1,"f"*64,GENESIS)

    def test_329_wrong_retained_predecessor_denied(self):
        proof=self.write()
        with self.assertRaisesRegex(Hold,"no unique"):
            self.check([self.succession_path],1,proof["digest"],"f"*64)

    def test_330_missing_candidate_refused(self):
        proof=self.write()
        with self.assertRaisesRegex(Hold,"no unique"):
            self.check([self.root/"missing.db"],1,proof["digest"],GENESIS)

    def test_331_duplicate_branch_path_denied(self):
        proof=self.write()
        with self.assertRaisesRegex(Hold,"duplicate"):
            self.check([self.succession_path,self.succession_path],1,proof["digest"],GENESIS)

    def test_332_restart_then_predecessor_pinned_successor(self):
        self.write()
        self.restart()
        second=self.write(NONCE2)
        row=self.store.db.execute("SELECT previous FROM receipts WHERE seq=2").fetchone()
        got=self.check([self.succession_path],2,second["digest"],row[0])
        self.assertEqual(got["sequence"],2)

def load_tests(loader,tests,pattern):
    return loader.loadTestsFromTestCase(Branch651Tests)

if __name__=="__main__":
    import unittest
    unittest.main(verbosity=2)
