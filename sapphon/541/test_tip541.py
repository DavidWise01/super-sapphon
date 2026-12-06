"""Focused new SAPPHON-541 tests; inherited cases selected explicitly separately."""
import tempfile
from pathlib import Path
import unittest
from cryptography.hazmat.primitives.asymmetric import ed25519
from succession492 import Hold, digest, public
from test_principal540 import Principal540Tests
from tip541 import TipWitness541, Admission541

class Tip541Tests(Principal540Tests):
    def setUp(self):
        super().setUp()
        self.pin_private=ed25519.Ed25519PrivateKey.generate()
        self.pin_path=Path(self.tmp.name)/'tip541.sqlite'
        self.tip=TipWitness541(self.pin_path,public(self.pin_private))
        self.addCleanup(self.tip.close)
        self.tip.pin(principal_ordinal=0,principal_tip='0'*64,witness_private=self.pin_private)
        self.admission=Admission541(self.registry,self.tip,self.pin_private)

    def protected_record(self, **kw):
        q,r,g=self.packet()
        return q,r,g,self.admission.commit(q,r,g,self.principal,**kw)

    def test_98_genesis(self):
        self.assertEqual(self.admission.validate()['status'],'MATCH')
    def test_99_protected_commit(self):
        q,r,g,receipt=self.protected_record()
        self.assertEqual(self.tip.verify()['journal_ordinal'],1)
        self.assertEqual(self.admission.recover_receipt(digest(q)),receipt)
    def test_100_double_nonce_rejected(self):
        q,r,g,_=self.protected_record()
        with self.assertRaises(Hold):self.admission.commit(q,r,g,self.principal)
    def test_101_two_commits(self):
        self.protected_record();self.protected_record()
        self.assertEqual(self.tip.verify()['journal_ordinal'],2)
    def test_102_truncation_hold(self):
        self.protected_record();self.protected_record()
        self.registry.conn.execute('DELETE FROM admitted WHERE ordinal=2')
        with self.assertRaises(Hold):self.admission.validate()
    def test_103_total_journal_deletion_hold(self):
        self.protected_record()
        self.registry.conn.execute('DELETE FROM admitted')
        with self.assertRaises(Hold):self.admission.validate()
    def test_104_pin_missing_hold(self):
        self.tip.db.execute('DELETE FROM pins')
        with self.assertRaises(Hold):self.admission.validate()
    def test_105_pin_corruption_hold(self):
        self.tip.db.execute('UPDATE pins SET journal_digest=? WHERE ordinal=1',('a'*64,))
        with self.assertRaises(Hold):self.admission.validate()
    def test_106_interrupted_commit_and_recovery(self):
        q,r,g=self.packet()
        with self.assertRaises(InterruptedError):self.admission.commit(q,r,g,self.principal,interrupt_after_commit=True)
        with self.assertRaises(Hold):self.admission.validate()
        self.assertEqual(self.admission.validate(allow_pending=True)['status'],'PENDING')
        self.admission.recover_pin()
        self.assertEqual(self.admission.recover_receipt(digest(q)),self.registry.recover(digest(q)))
    def test_107_recovered_original_nonce_cannot_recommit(self):
        q,r,g=self.packet()
        with self.assertRaises(InterruptedError):self.admission.commit(q,r,g,self.principal,interrupt_after_commit=True)
        self.admission.recover_pin()
        with self.assertRaises(Hold):self.admission.commit(q,r,g,self.principal)
    def test_108_restart_recovery(self):
        q,r,g=self.packet()
        with self.assertRaises(InterruptedError):self.admission.commit(q,r,g,self.principal,interrupt_after_commit=True)
        restarted=TipWitness541(self.pin_path,public(self.pin_private))
        try:
            Admission541(self.registry,restarted,self.pin_private).recover_pin()
            self.assertEqual(restarted.verify()['journal_ordinal'],1)
        finally:restarted.close()
    def test_109_wrong_pin_key(self):
        with self.assertRaises(Hold):self.tip.pin(principal_ordinal=1,principal_tip='a'*64,witness_private=ed25519.Ed25519PrivateKey.generate())
    def test_110_unexpected_pin_skips(self):
        with self.assertRaises(Hold):self.tip.pin(principal_ordinal=2,principal_tip='a'*64,witness_private=self.pin_private)
    def test_111_pin_unavailable_fails_closed(self):
        q,r,g=self.packet()
        no_key=Admission541(self.registry,self.tip,None)
        with self.assertRaises(Hold):no_key.commit(q,r,g,self.principal)
        self.assertEqual(self.registry.check()['ordinal'],0)
    def test_112_recover_read_only(self):
        q,r,g,rec=self.protected_record()
        before=self.tip.verify()
        for _ in range(3):self.assertEqual(self.admission.recover_receipt(digest(q)),rec)
        self.assertEqual(self.tip.verify()['pin_digest'],before['pin_digest'])
    def test_113_rollback_preserving_tip(self):
        q,r,g,_=self.protected_record()
        self.registry.conn.execute('DELETE FROM admitted')
        with self.assertRaises(Hold):self.admission.commit(q,r,g,self.principal)
    def test_114_empty_tip_replacement_counterexample(self):
        # Same administrator deletes BOTH histories, then seeds a new genesis.
        self.protected_record()
        self.registry.conn.execute('DELETE FROM admitted')
        self.tip.db.execute('DELETE FROM pins')
        self.tip.pin(principal_ordinal=0,principal_tip='0'*64,witness_private=self.pin_private)
        self.assertEqual(self.admission.validate()['status'],'MATCH')
    def test_115_recovered_pin_not_twice(self):
        q,r,g=self.packet()
        with self.assertRaises(InterruptedError):self.admission.commit(q,r,g,self.principal,interrupt_after_commit=True)
        first=self.admission.recover_pin()
        second=self.admission.recover_pin()
        self.assertEqual(first,second)
        self.assertEqual(self.tip.verify()['journal_ordinal'],1)

if __name__ == '__main__':
    names=[n for n in dir(Tip541Tests) if n.startswith('test_') and n.split('_')[1].isdigit() and int(n.split('_')[1])>=98]
    result=unittest.TextTestRunner(verbosity=2).run(unittest.TestSuite(Tip541Tests(n) for n in names))
    raise SystemExit(0 if result.wasSuccessful() else 1)