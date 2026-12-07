"""SAPPHON-596: selected external adoption tests; native execution required.

The adopter database is separate from the witness database but remains under
local fixture control. Run only test_596_ methods; do not infer independence.
"""
import copy
import os
import sqlite3
import unittest
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from succession492 import Hold, ZERO, certified, digest, public
from test_readback595 import Readback595Tests
from adoption596 import RecoveryAdoption596,verify_adoption


class Adoption596Tests(Readback595Tests):
    def setUp(self):
        super().setUp()
        self.adopter=Ed25519PrivateKey.generate()
        self.adopt_path=Path(self.temp.name)/'adopter596.db'
        self.adoption=RecoveryAdoption596(
            self.adopt_path,self.adopter,public(self.witness),
            public(self.verifier),digest(self.cp))

    def ready(self):
        _,_,authorization,committed=self.prepare()
        probe=self.probe(authorization)
        result=self.acquire(authorization,probe)
        return authorization,probe,result,committed

    def adopt(self,authorization,probe,result):
        return self.adoption.adopt(authorization,probe,result,ZERO,ZERO)

    def reopen(self,tip):
        return RecoveryAdoption596(
            self.adopt_path,self.adopter,public(self.witness),
            public(self.verifier),digest(self.cp),tip)

    def test_596_01_adoption_exact_receipt(self):
        auth,probe,result,committed=self.ready()
        adopted=self.adopt(auth,probe,result)
        self.assertEqual(adopted['body']['adopted_recovery_tip'],committed['recovery_tip'])
        self.assertEqual(verify_adoption(adopted,public(self.adopter),ZERO,ZERO,
            auth,probe,result,public(self.witness),digest(self.cp)),digest(adopted))

    def test_596_02_adoption_restart_highwater(self):
        auth,probe,result,_=self.ready()
        adopted=self.adopt(auth,probe,result)
        state=self.reopen(digest(adopted)).audit()
        self.assertEqual(state['count'],1)
        self.assertEqual(state['recovery_tip'],result['committed_recovery_tip'])

    def test_596_03_stale_external_adoption_tip_denied(self):
        auth,probe,result,_=self.ready()
        self.adopt(auth,probe,result)
        with self.assertRaises(Hold):self.reopen(ZERO)

    def test_596_04_duplicate_adoption_denied(self):
        auth,probe,result,_=self.ready()
        self.adopt(auth,probe,result)
        with self.assertRaises(Hold):
            self.adoption.adopt(auth,probe,result,self.adoption.expected_tip,ZERO)

    def test_596_05_foreign_adopter_signature_denied(self):
        auth,probe,result,_=self.ready()
        adopted=self.adopt(auth,probe,result)
        substituted=certified(Ed25519PrivateKey.generate(),adopted['body'])
        with self.assertRaises(Hold):
            verify_adoption(substituted,public(self.adopter),ZERO,ZERO,
                auth,probe,result,public(self.witness),digest(self.cp))

    def test_596_06_substituted_original_receipt_denied(self):
        auth,probe,result,_=self.ready()
        forged=copy.deepcopy(result)
        forged['original_recovery_certificate']['body']['nonce']='f'*64
        with self.assertRaises(Hold):self.adopt(auth,probe,forged)

    def test_596_07_tampered_adoption_row_denied(self):
        auth,probe,result,_=self.ready()
        adopted=self.adopt(auth,probe,result)
        with sqlite3.connect(self.adopt_path) as db:
            db.execute('UPDATE adoption596 SET signed_adoption=?',(b'{}',))
        with self.assertRaises(Hold):self.reopen(digest(adopted))

    def test_596_08_rolled_back_adoption_journal_denied(self):
        auth,probe,result,_=self.ready()
        adopted=self.adopt(auth,probe,result)
        with sqlite3.connect(self.adopt_path) as db:
            db.execute('DELETE FROM adoption596')
        with self.assertRaises(Hold):self.reopen(digest(adopted))

    def test_596_09_precommit_exception_rolls_back(self):
        auth,probe,result,_=self.ready()
        self.adoption._interrupt=lambda _:(_ for _ in ()).throw(RuntimeError('precommit'))
        with self.assertRaises(RuntimeError):self.adopt(auth,probe,result)
        self.adoption._interrupt=lambda _:None
        self.assertEqual(self.adoption.audit()['count'],0)
        self.adopt(auth,probe,result)

    def test_596_10_hard_exit_before_adoption_commit(self):
        if not hasattr(os,'fork'):self.skipTest('POSIX fork required')
        auth,probe,result,_=self.ready()
        pid=os.fork()
        if pid==0:
            self.adoption._interrupt=lambda _:os._exit(77)
            try:self.adopt(auth,probe,result)
            except BaseException:os._exit(99)
            os._exit(98)
        _,status=os.waitpid(pid,0)
        self.assertTrue(os.WIFEXITED(status))
        self.assertEqual(os.WEXITSTATUS(status),77)
        self.assertEqual(self.reopen(ZERO).audit()['count'],0)
        self.adopt(auth,probe,result)

if __name__=='__main__':
    names=sorted(k for k in vars(Adoption596Tests) if k.startswith('test_596_'))
    outcome=unittest.TextTestRunner(verbosity=2).run(
        unittest.TestSuite(Adoption596Tests(k) for k in names))
    raise SystemExit(0 if outcome.wasSuccessful() else 1)
