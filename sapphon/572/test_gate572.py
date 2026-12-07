"""SAPPHON-572 adversarial inventory pin gate qualification."""
import sqlite3, unittest
from contextlib import closing
from inventory571 import PinnedInventory571,InventoryCustodian571
from gate572 import InventoryGate572
from succession492 import Hold
from test_inventory571 import Inventory571Tests
from remote559 import CustodianServer559

class Gate572Tests(Inventory571Tests):
    def start(self):
        if not hasattr(self,'receipts_path'):
            return super().start()
        a=InventoryGate572(self.enrollment,self.pin,'custodian.alpha',self.historical,
            self.operator,self.floor.path,self.floor_tip,self.pin,self.admit,self.retained,
            receipt_path=self.receipts_path)
        self.authority=a
        self.server=CustodianServer559(('127.0.0.1',0),a,self.root/'server.crt',
            self.root/'server.key',self.root/'ca.pem')
        import threading
        self.thread=threading.Thread(target=self.server.serve_forever,daemon=True);self.thread.start()

    def pin_for_current(self):
        r=self.authority.audit_inventory()
        return PinnedInventory571(self.authority.body['operator_public'],self.pin,
            self.floor_tip,r['ordinal'],r['tip'])

    def _first(self,k):
        # The enrolled checkpoint must refer to a nonempty authentic history.
        n=self.nonce(572000+k)
        InventoryCustodian571.issue_atomic(self.authority,self.consumer()._request(n))
        p=self.pin_for_current();self.authority.enroll(p)
        return p

    def test_572_01_pin_required(self):
        with self.assertRaises(Hold):self.authority.issue_guarded(self.consumer()._request(self.nonce(57201)),expected_tip=self.zero)
    def test_572_02_enroll_existing(self):
        p=self._first(2);self.assertEqual(self.authority.observe()['tip'],p.tip)
    def test_572_03_reenroll_rejected(self):
        p=self._first(3)
        with self.assertRaises(Hold):self.authority.enroll(p)
    def test_572_04_wrong_operator_rejected(self):
        p=self._first(4)
        fake=PinnedInventory571('0'*64,self.pin,self.floor_tip,p.ordinal,p.tip)
        with self.assertRaises(Hold):self.authority._check(fake)
    def test_572_05_stale_writer(self):
        p=self._first(5)
        with self.assertRaises(Hold):self.authority.issue_guarded(self.consumer()._request(self.nonce(57205)),expected_tip='f'*64)
    def test_572_06_valid_guarded_write(self):
        p=self._first(6)
        self.authority.issue_guarded(self.consumer()._request(self.nonce(57206)),expected_tip=p.tip)
        self.assertEqual(self.authority.audit_inventory()['ordinal'],2)
    def test_572_07_unacknowledged_write_blocks_next(self):
        p=self._first(7)
        self.authority.issue_guarded(self.consumer()._request(self.nonce(57207)),expected_tip=p.tip)
        with self.assertRaises(Hold):self.authority.issue_guarded(self.consumer()._request(self.nonce(57208)),expected_tip=p.tip)
    def test_572_08_explicit_ack_unblocks(self):
        p=self._first(8)
        self.authority.issue_guarded(self.consumer()._request(self.nonce(57209)),expected_tip=p.tip)
        newer=self.pin_for_current();self.authority.acknowledge(newer,prior_tip=p.tip)
        self.authority.issue_guarded(self.consumer()._request(self.nonce(57210)),expected_tip=newer.tip)
        self.assertEqual(self.authority.audit_inventory()['ordinal'],3)
    def test_572_09_wrong_ack_prior(self):
        p=self._first(9)
        self.authority.issue_guarded(self.consumer()._request(self.nonce(57211)),expected_tip=p.tip)
        with self.assertRaises(Hold):self.authority.acknowledge(self.pin_for_current(),prior_tip='f'*64)
    def test_572_10_ack_skipped_ordinal(self):
        p=self._first(10)
        self.authority.issue_guarded(self.consumer()._request(self.nonce(57212)),expected_tip=p.tip)
        n=self.pin_for_current();fake=PinnedInventory571(n.pk,n.enrollment,n.floor,n.ordinal+1,n.tip)
        with self.assertRaises(Hold):self.authority.acknowledge(fake,prior_tip=p.tip)
    def test_572_11_origin_reset_detected(self):
        self._first(11)
        with closing(sqlite3.connect(self.historical)) as db:
            for t in ('consumed','originals','consumed_inventory'):db.execute(f'DELETE FROM {t}')
            db.commit()
        with self.assertRaises(Hold):self.authority.observe()
    def test_572_12_origin_reset_denies_admission(self):
        p=self._first(12)
        with closing(sqlite3.connect(self.historical)) as db:
            for t in ('consumed','originals','consumed_inventory'):db.execute(f'DELETE FROM {t}')
            db.commit()
        with self.assertRaises(Hold):self.authority.issue_guarded(self.consumer()._request(self.nonce(57213)),expected_tip=p.tip)
    def test_572_13_mutated_inventory_hold(self):
        self._first(13)
        with closing(sqlite3.connect(self.historical)) as db:
            db.execute('UPDATE consumed_inventory SET tip=?',('f'*64,));db.commit()
        with self.assertRaises(Hold):self.authority.observe()
    def test_572_14_duplicate_nonce_hold(self):
        p=self._first(14)
        old=self.nonce(572014)
        # First entry nonce is 572014; duplicate must be rejected.
        with self.assertRaises(Hold):self.authority.issue_guarded(self.consumer()._request(old),expected_tip=p.tip)
    def test_572_15_recovery_is_not_fabricated(self):
        p=self._first(15)
        self.authority.issue_guarded(self.consumer()._request(self.nonce(57215)),expected_tip=p.tip)
        with self.assertRaises(Hold):self.authority.observe()
    def test_572_17_live_wire_blocks_without_pin(self):
        with self.assertRaises(Hold):self.consumer().consume(self.nonce(57217),self.zero)
        self.assertEqual(self.authority.audit_inventory()["ordinal"],0)
    def test_572_18_live_wire_after_enroll(self):
        self._first(18)
        tip=self.consumer().consume(self.nonce(57219),self.zero)
        self.assertEqual(self.consumer().verify_consumed(tip)["count"],1)
        with self.assertRaises(Hold):self.consumer().consume(self.nonce(57220),tip)
    def test_572_16_joint_pin_replacement_counterexample(self):
        # A reset origin and a *new* verifier enrollment can form alternate genesis.
        self._first(16)
        with closing(sqlite3.connect(self.historical)) as db:
            for t in ('consumed','originals','consumed_inventory'):db.execute(f'DELETE FROM {t}')
            db.commit()
        self.assertEqual(self.authority.audit_inventory()['ordinal'],0)
        with self.assertRaises(Hold):self.authority.observe()

if __name__=='__main__':
    tests=sorted(n for n in vars(Gate572Tests) if n.startswith('test_572_'))
    res=unittest.TextTestRunner(verbosity=2).run(unittest.TestSuite(Gate572Tests(n) for n in tests))
    raise SystemExit(not res.wasSuccessful())