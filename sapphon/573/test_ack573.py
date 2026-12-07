"""SAPPHON-573 selected persistent acknowledgment tests (not inherited auto-discovery)."""
import sqlite3, unittest
from contextlib import closing
from pathlib import Path
from test_gate572 import Gate572Tests
from ack573 import PersistentGate573,DurableAcknowledgments573
from inventory571 import InventoryCustodian571,PinnedInventory571,ZERO
from succession492 import Hold
from remote559 import CustodianServer559

class Ack573Tests(Gate572Tests):
    def start(self):
        if not hasattr(self,'receipts_path'):return super().start()
        self.ack_path=self.root/'ack573.db'
        self.authority=PersistentGate573(self.enrollment,self.pin,'custodian.alpha',self.historical,
            self.operator,self.floor.path,self.floor_tip,self.pin,self.admit,self.retained,
            receipt_path=self.receipts_path,ack_path=self.ack_path)
        self.server=CustodianServer559(('127.0.0.1',0),self.authority,self.root/'server.crt',
            self.root/'server.key',self.root/'ca.pem')
        import threading
        self.thread=threading.Thread(target=self.server.serve_forever,daemon=True);self.thread.start()

    def bootstrap(self):
        # Historical fixture is constructed before the 573 admission gate is activated.
        if self.authority.acks.audit()['count']==0:
            req=self.consumer()._request(self.nonce(573000))
            InventoryCustodian571.issue_atomic(self.authority,req)
            r=self.authority.audit_inventory()
            pin=PinnedInventory571(self.authority.body['operator_public'],self.pin,
                                    self.floor_tip,r['ordinal'],r['tip'])
            tip=self.authority.enroll(pin)
            return pin,tip
        p=self.authority.acks.checkpoint();return p,self.authority.acks.audit()['tip']

    def test_573_01_denies_without_ack(self):
        with self.assertRaises(Hold):self.authority.issue_guarded(self.consumer()._request(self.nonce(57301)),expected_tip=ZERO)
    def test_573_02_enrollment_persists(self):
        pin,tip=self.bootstrap()
        self.assertEqual(self.authority.acks.audit()['tip'],tip)
        self.assertEqual(self.authority.acks.checkpoint().tip,pin.tip)
    def test_573_03_live_admission(self):
        p,_=self.bootstrap()
        self.consumer().consume(self.nonce(57303),self.zero)
        self.assertEqual(self.authority.audit_inventory()['ordinal'],2)
    def test_573_04_requires_ack_advance(self):
        self.bootstrap();self.consumer().consume(self.nonce(57304),self.zero)
        with self.assertRaises(Hold):self.consumer().consume(self.nonce(57305),self.zero)
    def test_573_05_ack_successor_after_write(self):
        p,_=self.bootstrap();self.authority.issue_guarded(self.consumer()._request(self.nonce(57306)),expected_tip=p.tip)
        report=self.authority.audit_inventory()
        successor=PinnedInventory571(p.pk,p.enrollment,p.floor,report['ordinal'],report['tip'])
        next_ack=self.authority.acknowledge(successor,prior_tip=p.tip)
        self.assertNotEqual(next_ack,ZERO)
        self.authority.issue_guarded(self.consumer()._request(self.nonce(57307)),expected_tip=successor.tip)
        self.assertEqual(self.authority.audit_inventory()['ordinal'],3)
    def test_573_06_restart_reloads_ack(self):
        p,tip=self.bootstrap();self.stop();self.start()
        self.assertEqual(self.authority.acks.audit()['tip'],tip)
        self.assertEqual(self.authority.observe()['tip'],p.tip)
    def test_573_07_stale_writer_rejected(self):
        p,tip=self.bootstrap();self.authority.issue_guarded(self.consumer()._request(self.nonce(57308)),expected_tip=p.tip)
        r=self.authority.audit_inventory();n=PinnedInventory571(p.pk,p.enrollment,p.floor,r['ordinal'],r['tip'])
        with self.assertRaises(Hold):self.authority.acks.append(n,self.authority.operator_private,prior_ack_tip=ZERO,prior_inventory_tip=p.tip)
    def test_573_08_missing_history_with_surviving_pin(self):
        _,tip=self.bootstrap()
        with closing(sqlite3.connect(self.ack_path)) as db:db.execute('DELETE FROM acknowledgments');db.commit()
        with self.assertRaises(Hold):self.authority.acks.audit() if self.authority.acks.pinned_ack_tip is not None else DurableAcknowledgments573(self.ack_path,self.authority.body['operator_public'],self.pin,self.floor_tip,pinned_ack_tip=tip)
    def test_573_09_origin_reset_with_retained_ack(self):
        self.bootstrap()
        with closing(sqlite3.connect(self.historical)) as db:
            for t in ('consumed','originals','consumed_inventory'):db.execute(f'DELETE FROM {t}')
            db.commit()
        with self.assertRaises(Hold):self.authority.observe()
    def test_573_10_corrupt_signature_hold(self):
        self.bootstrap()
        with closing(sqlite3.connect(self.ack_path)) as db:
            db.execute('UPDATE acknowledgments SET tip=?',('f'*64,));db.commit()
        with self.assertRaises(Hold):self.authority.acks.audit()
    def test_573_11_duplicate_enroll(self):
        p,_=self.bootstrap()
        with self.assertRaises(Hold):self.authority.enroll(p)
    def test_573_12_wrong_ack_prior(self):
        p,_=self.bootstrap();self.authority.issue_guarded(self.consumer()._request(self.nonce(57312)),expected_tip=p.tip)
        r=self.authority.audit_inventory();q=PinnedInventory571(p.pk,p.enrollment,p.floor,r['ordinal'],r['tip'])
        with self.assertRaises(Hold):self.authority.acknowledge(q,prior_tip='f'*64)
    def test_573_13_truncated_ack_detected_by_external_pin_restart(self):
        p,tip=self.bootstrap();self.stop()
        with closing(sqlite3.connect(self.ack_path)) as db:db.execute('DELETE FROM acknowledgments');db.commit()
        with self.assertRaises(Hold):DurableAcknowledgments573(self.ack_path,p.pk,p.enrollment,p.floor,pinned_ack_tip=tip)
    def test_573_14_no_external_pin_joint_reset_counterexample(self):
        self.bootstrap();self.stop()
        with closing(sqlite3.connect(self.ack_path)) as db:db.execute('DELETE FROM acknowledgments');db.commit()
        state=DurableAcknowledgments573(self.ack_path,self.authority.body['operator_public'],self.pin,self.floor_tip).audit()
        self.assertEqual(state['count'],0)

if __name__=='__main__':
    names=sorted(n for n in vars(Ack573Tests) if n.startswith('test_573_'))
    outcome=unittest.TextTestRunner(verbosity=2).run(unittest.TestSuite(Ack573Tests(n) for n in names))
    raise SystemExit(not outcome.wasSuccessful())
