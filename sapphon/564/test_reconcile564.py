"""Selected SAPPHON-564 signed receipt and cross-ledger tests."""
import unittest, tempfile, sqlite3
from pathlib import Path
from contextlib import closing
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from succession492 import Hold, certified, digest, public
from admission563 import ChallengeLedger563, ADMISSION_PROTO
from reconcile564 import RetainedReceipts564,Reconciler564

class Reconcile564Tests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name);self.private=Ed25519PrivateKey.generate()
        self.tip='a'*64;self.ordinal=1
        self.admit=ChallengeLedger563(self.root/'admit.sqlite',self.tip,self.ordinal)
        self.retained=RetainedReceipts564(self.root/'retained.sqlite',public(self.private),self.tip,self.ordinal)
    def add(self,k=1,retain=True,commit=True):
        nonce=f'{k:064x}';rq=digest({'request':k});response={'signed':'historic','ordinal':k};rh=digest(response)
        self.admit.reserve(nonce,rq,self.tip,self.ordinal)
        if commit:self.admit.commit(nonce,rh)
        receipt=certified(self.private,{'protocol':ADMISSION_PROTO,'nonce':nonce,'request_digest':rq,
          'highwater_tip':self.tip,'highwater_ordinal':self.ordinal,
          'historical_response':response,'result_digest':rh})
        if retain:self.retained.retain(receipt)
        return nonce,receipt
    def test_01_empty_inventory(self):self.assertEqual(Reconciler564(self.admit,self.retained).check()['count'],0)
    def test_02_full_single(self):self.add();self.assertEqual(Reconciler564(self.admit,self.retained).check()['count'],1)
    def test_03_full_multiple(self):
        for k in range(1,4):self.add(k)
        self.assertEqual(Reconciler564(self.admit,self.retained).check()['count'],3)
    def test_04_committed_missing_receipt_holds(self):
        self.add(retain=False)
        with self.assertRaises(Hold):Reconciler564(self.admit,self.retained).check()
    def test_05_pending_unrecoverable(self):
        self.add(commit=False,retain=False)
        with self.assertRaises(Hold):Reconciler564(self.admit,self.retained).check()
        self.assertEqual(self.admit.audit()[0]['status'],'PENDING')
    def test_06_orphan_receipt_holds(self):
        _,cert=self.add();
        with closing(sqlite3.connect(self.admit.path)) as db:db.execute('DELETE FROM challenges');db.commit()
        with self.assertRaises(Hold):Reconciler564(self.admit,self.retained).check()
    def test_07_retained_corruption_holds(self):
        self.add()
        with closing(sqlite3.connect(self.retained.path)) as db:db.execute("UPDATE receipts SET receipt_hash=?",('f'*64,));db.commit()
        with self.assertRaises(Hold):Reconciler564(self.admit,self.retained).check()
    def test_08_result_mismatch_holds(self):
        self.add()
        with closing(sqlite3.connect(self.admit.path)) as db:db.execute("UPDATE challenges SET result_digest=?",('f'*64,));db.commit()
        with self.assertRaises(Hold):Reconciler564(self.admit,self.retained).check()
    def test_09_replay_retention_holds(self):
        _,receipt=self.add()
        with self.assertRaises(Hold):self.retained.retain(receipt)
    def test_10_wrong_signer_holds(self):
        _,receipt=self.add(retain=False)
        fake=certified(Ed25519PrivateKey.generate(),receipt['body'])
        with self.assertRaises(Hold):self.retained.retain(fake)
    def test_11_wrong_highwater_holds(self):
        _,receipt=self.add(retain=False); b=dict(receipt['body']);b['highwater_tip']='b'*64
        with self.assertRaises(Hold):self.retained.retain(certified(self.private,b))
    def test_12_pinned_inventory_survives_restart(self):
        self.add();snapshot=Reconciler564(self.admit,self.retained).check()['inventory_digest']
        anew=ChallengeLedger563(self.admit.path,self.tip,self.ordinal)
        rnew=RetainedReceipts564(self.retained.path,public(self.private),self.tip,self.ordinal)
        self.assertEqual(Reconciler564(anew,rnew,snapshot).check()['count'],1)
    def test_13_pinned_inventory_detects_joint_erase(self):
        self.add();snap=Reconciler564(self.admit,self.retained).check()['inventory_digest']
        with closing(sqlite3.connect(self.admit.path)) as db:db.execute('DELETE FROM challenges');db.commit()
        with closing(sqlite3.connect(self.retained.path)) as db:db.execute('DELETE FROM receipts');db.commit()
        with self.assertRaises(Hold):Reconciler564(self.admit,self.retained,snap).check()
    def test_14_unpinned_joint_erase_counterexample(self):
        self.add()
        with closing(sqlite3.connect(self.admit.path)) as db:db.execute('DELETE FROM challenges');db.commit()
        with closing(sqlite3.connect(self.retained.path)) as db:db.execute('DELETE FROM receipts');db.commit()
        self.assertEqual(Reconciler564(self.admit,self.retained).check()['count'],0)
    def test_15_modified_retained_bytes_holds(self):
        self.add()
        with closing(sqlite3.connect(self.retained.path)) as db:db.execute("UPDATE receipts SET receipt=?",(b'{}',));db.commit()
        with self.assertRaises(Hold):Reconciler564(self.admit,self.retained).check()
    def test_16_no_silent_repair(self):
        self.add(retain=False)
        before=self.admit.audit()
        with self.assertRaises(Hold):Reconciler564(self.admit,self.retained).check()
        self.assertEqual(before,self.admit.audit())

if __name__=='__main__':unittest.main(verbosity=2)