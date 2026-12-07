import copy
import os
import sqlite3
import tempfile
import unittest
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from dual_witness600 import ZERO, Hold, Witness600, sign, pub, sha, verify_dual, ACCEPT_598

class Dual600(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.keeper = Ed25519PrivateKey.generate()
        self.a = Ed25519PrivateKey.generate()
        self.b = Ed25519PrivateKey.generate()
        self.enrollment = '1'*64
        self.original = sign(self.keeper, {
            'protocol':ACCEPT_598,'operation':'accept','ordinal':1,
            'previous_acceptance_tip':ZERO,'predecessor_adoption_tip':ZERO,
            'adopted_tip':'2'*64,'challenge_nonce':'3'*64,
            'challenge_hash':'4'*64,'original_sha256':'5'*64,
            'readback_sha256':'6'*64,'enrollment_digest':self.enrollment,
            'adopter_public':'7'*64,'verifier_public':'8'*64})
        self.wa = Witness600(self.root/'a.db','witness-A',self.a,pub(self.keeper),self.enrollment)
        self.wb = Witness600(self.root/'b.db','witness-B',self.b,pub(self.keeper),self.enrollment)

    def observe(self):
        return self.wa.observe(self.original,ZERO), self.wb.observe(self.original,ZERO)

    def verify(self,ra,rb,original=None,tip_a=None,tip_b=None,source=None,ia='witness-A',ib='witness-B'):
        return verify_dual(original or self.original,ra,rb,pub(self.keeper),self.enrollment,
            tip_a if tip_a is not None else sha(ra),tip_b if tip_b is not None else sha(rb),ia,ib,source if source is not None else sha(self.original),pub(self.a),pub(self.b))

    def test_01_dual_parity(self):
        ra,rb=self.observe()
        self.assertTrue(self.verify(ra,rb)['documentary_parity'])

    def test_02_restarts_preserve_independent_tips(self):
        ra,rb=self.observe()
        self.assertEqual(Witness600(self.root/'a.db','witness-A',self.a,pub(self.keeper),self.enrollment,sha(ra)).audit()['count'],1)
        self.assertEqual(Witness600(self.root/'b.db','witness-B',self.b,pub(self.keeper),self.enrollment,sha(rb)).audit()['count'],1)

    def test_03_stale_tip_denied(self):
        ra,rb=self.observe()
        with self.assertRaises(Hold):self.verify(ra,rb,tip_a=ZERO)

    def test_04_replaced_source_denied(self):
        ra,rb=self.observe()
        tampered=sign(self.keeper,{**self.original['body'],'adopted_tip':'f'*64})
        with self.assertRaises(Hold):self.verify(ra,rb,original=tampered)

    def test_05_forged_witness_denied(self):
        ra,rb=self.observe()
        forged=sign(Ed25519PrivateKey.generate(),rb['body'])
        with self.assertRaises(Hold):self.verify(ra,forged)

    def test_06_same_signing_key_denied(self):
        ra,_=self.observe()
        forged=sign(self.a,{**ra['body'],'identity':'witness-B'})
        with self.assertRaises(Hold):self.verify(ra,forged)

    def test_07_same_identity_denied(self):
        ra,rb=self.observe()
        with self.assertRaises(Hold):self.verify(ra,rb,ib='witness-A')

    def test_08_deleted_witness_history_denied(self):
        ra,_=self.observe()
        with sqlite3.connect(self.root/'a.db') as db:db.execute('DELETE FROM witness600')
        with self.assertRaises(Hold):Witness600(self.root/'a.db','witness-A',self.a,pub(self.keeper),self.enrollment,sha(ra))

    def test_09_substituted_stored_original_denied(self):
        ra,_=self.observe()
        with sqlite3.connect(self.root/'a.db') as db:db.execute('UPDATE witness600 SET original=?',(b'{}',))
        with self.assertRaises(Hold):Witness600(self.root/'a.db','witness-A',self.a,pub(self.keeper),self.enrollment,sha(ra))

    def test_10_duplicate_admission_denied(self):
        self.observe()
        with self.assertRaises(Hold):self.wa.observe(self.original,self.wa.expected_tip)

    def test_11_precommit_interrupt_no_phantom(self):
        self.wa.interrupt=lambda _:(_ for _ in ()).throw(RuntimeError('cut'))
        with self.assertRaises(RuntimeError):self.wa.observe(self.original,ZERO)
        self.wa.interrupt=lambda _:None
        self.assertEqual(self.wa.audit()['count'],0)

    def test_12_wrong_enrollment_denied(self):
        ra,_=self.observe()
        with self.assertRaises(Hold):Witness600(self.root/'a.db','witness-A',self.a,pub(self.keeper),'f'*64,sha(ra))

    def test_13_wrong_external_source_tip_denied(self):
        ra,rb=self.observe()
        with self.assertRaises(Hold):self.verify(ra,rb,source=ZERO)

    def test_14_missing_one_witness_denied(self):
        ra,rb=self.observe()
        with self.assertRaises(Hold):self.verify(ra,{},tip_b=ZERO)

    def test_15_hard_exit_precommit(self):
        if not hasattr(os,'fork'):self.skipTest('POSIX fork unavailable')
        pid=os.fork()
        if pid==0:
            self.wa.interrupt=lambda _:os._exit(77)
            try:self.wa.observe(self.original,ZERO)
            except BaseException:os._exit(99)
            os._exit(98)
        _,status=os.waitpid(pid,0)
        self.assertTrue(os.WIFEXITED(status))
        self.assertEqual(os.WEXITSTATUS(status),77)
        self.assertEqual(self.wa.audit()['count'],0)

if __name__=='__main__':unittest.main(verbosity=2)
