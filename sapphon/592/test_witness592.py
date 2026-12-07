"""SAPPHON-592: 11 witness admission / replay tests. Run with repository imports."""
import sqlite3, tempfile, unittest
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from succession492 import Hold, ZERO, public, certified, digest
from highwater591 import PROTO as CHECKPOINT_PROTO
from witness592 import Witness592, PROTO, verify_readback

class Witness592Tests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup)
        self.path=Path(self.temp.name)/'witness.db'
        self.witness=Ed25519PrivateKey.generate()
        self.cpkey=Ed25519PrivateKey.generate()
        self.verifier=Ed25519PrivateKey.generate()
        self.cp=certified(self.cpkey,{'protocol':CHECKPOINT_PROTO,'ordinal':1,
            'previous_checkpoint':ZERO,'witness_public':public(self.cpkey),
            'custody_count':1,'reconciliation_count':1,'custody_tip':'a'*64,
            'recovery_tip':'b'*64})
        self.s=Witness592(self.path,self.witness,public(self.cpkey),
            public(self.verifier),digest(self.cp))
    def admitted(self):return self.s.admit(self.cp,ZERO)
    def challenge(self,nonce='c'*64,tip=None):
        return certified(self.verifier,{'protocol':PROTO,'operation':'readback',
            'nonce':nonce,'expected_witness_tip':tip or self.s.expected_tip,
            'enrollment_digest':digest(self.cp)})
    def restarted(self,tip):
        return Witness592(self.path,self.witness,public(self.cpkey),
            public(self.verifier),digest(self.cp),tip)
    def test_592_01_genesis_restart(self):
        r=self.admitted()
        self.assertEqual(self.restarted(digest(r)).audit()['ordinal'],1)
    def test_592_02_signed_readback(self):
        r=self.admitted();c=self.challenge();a=self.s.readback(c)
        self.assertTrue(verify_readback(c,a,public(self.witness),digest(r),digest(self.cp)))
    def test_592_03_nonce_replay(self):
        self.admitted();c=self.challenge();self.s.readback(c)
        with self.assertRaises(Hold):self.s.readback(c)
    def test_592_04_foreign_verifier_denied(self):
        self.admitted();c=self.challenge()
        bad=certified(Ed25519PrivateKey.generate(),c['body'])
        with self.assertRaises(Hold):self.s.readback(bad)
    def test_592_05_external_tip_required(self):
        self.admitted()
        with self.assertRaises(Hold):self.restarted(ZERO)
    def test_592_06_substituted_genesis_denied(self):
        altered=certified(self.cpkey,{**self.cp['body'],'custody_tip':'f'*64})
        with self.assertRaises(Hold):self.s.admit(altered,ZERO)
    def test_592_07_wrong_readback_pin_denied(self):
        r=self.admitted();c=self.challenge();a=self.s.readback(c)
        with self.assertRaises(Hold):
            verify_readback(c,a,public(self.witness),digest(r),'f'*64)
    def test_592_08_admission_exception_rollback(self):
        self.s._interrupt=lambda _:(_ for _ in ()).throw(RuntimeError('interrupt'))
        with self.assertRaises(RuntimeError):self.admitted()
        self.assertEqual(self.s.audit()['ordinal'],0)
        self.s._interrupt=lambda _:None
        self.admitted()
    def test_592_09_readback_exception_rollback(self):
        self.admitted();c=self.challenge()
        self.s._interrupt=lambda _:(_ for _ in ()).throw(RuntimeError('interrupt'))
        with self.assertRaises(RuntimeError):self.s.readback(c)
        self.s._interrupt=lambda _:None
        self.assertEqual(self.s.audit()['challenges'],0)
        self.s.readback(c)
    def test_592_10_tampered_checkpoint_denied(self):
        self.admitted();tip=self.s.expected_tip
        with sqlite3.connect(self.path) as db:
            db.execute('UPDATE witness592 SET checkpoint=?',(b'{}',))
        with self.assertRaises(Hold):self.restarted(tip)
    def test_592_11_erased_challenge_gap_documented(self):
        self.admitted();self.s.readback(self.challenge())
        with sqlite3.connect(self.path) as db:
            db.execute('DELETE FROM witness_challenges592')
        # Known limitation: witness tip does not bind challenge transcript count.
        self.assertEqual(self.s.audit()['challenges'],0)

if __name__=='__main__':
    suite=unittest.TestSuite(Witness592Tests(n) for n in sorted(
        n for n in vars(Witness592Tests) if n.startswith('test_592_')))
    result=unittest.TextTestRunner(verbosity=2).run(suite)
    raise SystemExit(0 if result.wasSuccessful() else 1)
