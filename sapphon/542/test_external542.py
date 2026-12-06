"""Focused SAPPHON-542 tests. Execute only methods prefixed test_542_."""
import unittest
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric import ed25519
from succession492 import Hold, public, digest
from test_tip541 import Tip541Tests
from external542 import ExternalFloor542, Admission542

class External542Tests(Tip541Tests):
    def setUp(self):
        super().setUp()
        self.external_private=ed25519.Ed25519PrivateKey.generate()
        self.external_path=Path(self.tmp.name)/'independent_floor542.sqlite'
        self.external=ExternalFloor542(self.external_path,public(self.external_private))
        self.addCleanup(self.external.close)
        self.external.record(pin=self.tip.verify(),private_key=self.external_private)
        self.release=Admission542(self.admission,self.external,self.external_private)

    def write(self, **kwargs):
        q,r,g=self.packet()
        return q,r,g,self.release.commit(q,r,g,self.principal,**kwargs)

    def test_542_01_genesis(self):
        self.assertEqual(self.release.check(),'MATCH')
    def test_542_02_commit_and_readback(self):
        q,r,g,receipt=self.write()
        self.assertEqual(self.release.recover_receipt(digest(q)),receipt)
        self.assertEqual(self.external.read()['journal_ordinal'],1)
    def test_542_03_two_distinct_nonces(self):
        self.write();self.write()
        self.assertEqual(self.external.read()['journal_ordinal'],2)
    def test_542_04_original_nonce_replay(self):
        q,r,g,_=self.write()
        with self.assertRaises(Hold):self.release.commit(q,r,g,self.principal)
    def test_542_05_delete_original_retained_external(self):
        self.write()
        self.registry.conn.execute('DELETE FROM admitted')
        self.tip.db.execute('DELETE FROM pins WHERE ordinal=2')
        with self.assertRaises(Hold):self.release.check()
    def test_542_06_delete_local_pin_external_survives(self):
        self.write()
        self.tip.db.execute('DELETE FROM pins')
        with self.assertRaises(Hold):self.release.check()
    def test_542_07_interrupt_after_local_pin(self):
        q,r,g=self.packet()
        with self.assertRaises(InterruptedError):self.release.commit(q,r,g,self.principal,interruption='after_local_pin')
        with self.assertRaises(Hold):self.release.check()
        self.release.recover_external()
        self.assertEqual(self.release.recover_receipt(digest(q)),self.registry.recover(digest(q)))
    def test_542_08_recovery_is_idempotent(self):
        q,r,g=self.packet()
        with self.assertRaises(InterruptedError):self.release.commit(q,r,g,self.principal,interruption='after_local_pin')
        a=self.release.recover_external(); b=self.release.recover_external()
        self.assertEqual(a,b)
    def test_542_09_wrong_external_key_rejected(self):
        self.admission.commit(*self.packet(),self.principal)
        with self.assertRaises(Hold):self.external.record(pin=self.tip.verify(),private_key=ed25519.Ed25519PrivateKey.generate())
    def test_542_10_tampered_external_chain(self):
        self.write()
        self.external.db.execute("UPDATE retained SET tip_digest=? WHERE seq=2",('a'*64,))
        with self.assertRaises(Hold):self.release.check()
    def test_542_11_restart_external_readback(self):
        self.write()
        restarted=ExternalFloor542(self.external_path,public(self.external_private))
        try:self.assertEqual(restarted.verify_against(self.tip.verify()),'MATCH')
        finally:restarted.close()
    def test_542_12_joint_rollback_counterexample(self):
        self.write()
        self.registry.conn.execute('DELETE FROM admitted')
        self.tip.db.execute('DELETE FROM pins')
        self.tip.pin(principal_ordinal=0,principal_tip='0'*64,witness_private=self.pin_private)
        self.external.db.execute('DELETE FROM retained')
        self.external.record(pin=self.tip.verify(),private_key=self.external_private)
        self.assertEqual(self.release.check(),'MATCH')  # This is a security LIMITATION, not finality.

if __name__=='__main__':
    cases=unittest.defaultTestLoader.loadTestsFromTestCase(External542Tests)
    names=[n for n in dir(External542Tests) if n.startswith('test_542_')]
    suite=unittest.TestSuite(External542Tests(n) for n in names)
    result=unittest.TextTestRunner(verbosity=2).run(suite)
    raise SystemExit(0 if result.wasSuccessful() else 1)