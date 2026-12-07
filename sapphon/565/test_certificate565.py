import unittest,tempfile,sqlite3
from pathlib import Path
from contextlib import closing
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from succession492 import Hold,ZERO,public,digest
from test_reconcile564 import Reconcile564Tests
from reconcile564 import Reconciler564
from certificate565 import InventoryFloor565

class Certificate565Tests(Reconcile564Tests):
    # Inherited helper fixtures; inherited test methods also execute.
    def setUp(self):
        super().setUp()
        self.operator=Ed25519PrivateKey.generate()
        self.enrollment=digest({'enrollment':'fixed-test'})
        self.floor=InventoryFloor565(self.root/'floor.sqlite',public(self.operator),self.enrollment)
    def issue(self,tip=ZERO):
        return self.floor.append(self.operator,Reconciler564(self.admit,self.retained),tip)['tip']
    def test_565_01_empty_floor(self):
        self.assertEqual(self.floor.audit(ZERO)['count'],0)
    def test_565_02_signed_issue_and_verify(self):
        self.add();tip=self.issue();self.assertEqual(self.floor.verify_exact(tip,Reconciler564(self.admit,self.retained))['body']['count'],1)
    def test_565_03_restart(self):
        self.add();tip=self.issue();floor=InventoryFloor565(self.floor.path,public(self.operator),self.enrollment)
        self.assertEqual(floor.audit(tip)['tip'],tip)
    def test_565_04_wrong_signer(self):
        self.add();bad=InventoryFloor565(self.root/'other.sqlite',public(self.operator),self.enrollment)
        with self.assertRaises(Hold):bad.append(Ed25519PrivateKey.generate(),Reconciler564(self.admit,self.retained),ZERO)
    def test_565_05_missing_pin_holds(self):
        with self.assertRaises(Hold):self.floor.audit(None)
    def test_565_06_truncation_holds(self):
        self.add();tip=self.issue()
        with closing(sqlite3.connect(self.floor.path)) as db:db.execute('DELETE FROM floors');db.commit()
        with self.assertRaises(Hold):self.floor.audit(tip)
    def test_565_07_joint_origin_erase_detected(self):
        self.add();tip=self.issue()
        with closing(sqlite3.connect(self.admit.path)) as db:db.execute('DELETE FROM challenges');db.commit()
        with closing(sqlite3.connect(self.retained.path)) as db:db.execute('DELETE FROM receipts');db.commit()
        with self.assertRaises(Hold):self.floor.verify_exact(tip,Reconciler564(self.admit,self.retained))
    def test_565_08_changed_tip(self):
        self.add();tip=self.issue()
        with self.assertRaises(Hold):self.floor.audit('a'*64)
    def test_565_09_changed_cert(self):
        self.add();tip=self.issue()
        with closing(sqlite3.connect(self.floor.path)) as db:db.execute('UPDATE floors SET cert=?',(b'{}',));db.commit()
        with self.assertRaises(Hold):self.floor.audit(tip)
    def test_565_10_append_next(self):
        self.add();tip=self.issue();self.add(2);tip2=self.issue(tip)
        self.assertEqual(self.floor.audit(tip2)['count'],2)
    def test_565_11_stale_writer(self):
        self.add();self.issue()
        with self.assertRaises(Hold):self.issue()
    def test_565_12_no_silent_repair(self):
        self.add(retain=False)
        with self.assertRaises(Hold):self.issue()
        self.assertEqual(self.floor.audit(ZERO)['count'],0)
    def test_565_13_joint_floor_and_pin_replacement_counterexample(self):
        self.add();self.issue()
        with closing(sqlite3.connect(self.floor.path)) as db:db.execute('DELETE FROM floors');db.commit()
        with closing(sqlite3.connect(self.admit.path)) as db:db.execute('DELETE FROM challenges');db.commit()
        with closing(sqlite3.connect(self.retained.path)) as db:db.execute('DELETE FROM receipts');db.commit()
        self.assertEqual(self.floor.audit(ZERO)['count'],0) # stale pinned tip discarded

if __name__=='__main__':unittest.main(verbosity=2)
