"""SAPPHON-571 signed inventory / one-transaction receipt adversarial tests."""
import copy, multiprocessing, os, sqlite3, unittest
from contextlib import closing
from test_atomic570 import Atomic570Tests
from remote559 import CustodianServer559
from inventory571 import InventoryCustodian571,PinnedInventory571
from succession492 import Hold


def die_before_inventory(authority,request):
    authority.issue_atomic(request,before_inventory=lambda:os._exit(71))
    os._exit(72)

class Inventory571Tests(Atomic570Tests):
    def start(self):
        if not hasattr(self,'receipts_path'):
            return super().start()
        authority=InventoryCustodian571(self.enrollment,self.pin,'custodian.alpha',self.historical,
            self.operator,self.floor.path,self.floor_tip,self.pin,self.admit,self.retained,
            receipt_path=self.receipts_path)
        self.authority=authority
        self.server=CustodianServer559(('127.0.0.1',0),authority,self.root/'server.crt',
            self.root/'server.key',self.root/'ca.pem')
        import threading
        self.thread=threading.Thread(target=self.server.serve_forever,daemon=True);self.thread.start()
    def inventory_pin(self):
        report=self.authority.audit_inventory()
        return PinnedInventory571(self.authority.body['operator_public'],self.pin,
                                  self.floor_tip,report['ordinal'],report['tip'])
    def test_571_01_joint_commit(self):
        n=self.nonce(57101);self.consumer().consume(n,self.zero)
        report=self.authority.audit_inventory()
        self.assertEqual(report['ordinal'],1);self.assertTrue(self.inventory_pin().verify(report))
    def test_571_02_two_sequential_consumptions(self):
        n=self.nonce(57102);tip=self.consumer().consume(n,self.zero)
        self.consumer().consume(self.nonce(57103),tip)
        self.assertEqual(self.authority.audit_inventory()['ordinal'],2)
    def test_571_03_server_restart(self):
        self.consumer().consume(self.nonce(57104),self.zero)
        p=self.inventory_pin();self.stop();self.start();self.assertTrue(p.verify(self.authority.audit_inventory()))
    def test_571_04_delete_nonce_row_hold(self):
        self.consumer().consume(self.nonce(57105),self.zero)
        with closing(sqlite3.connect(self.historical)) as db:db.execute('DELETE FROM consumed');db.commit()
        with self.assertRaises(Hold):self.authority.audit_inventory()
    def test_571_05_delete_original_row_hold(self):
        self.consumer().consume(self.nonce(57106),self.zero)
        with closing(sqlite3.connect(self.historical)) as db:db.execute('DELETE FROM originals');db.commit()
        with self.assertRaises(Hold):self.authority.audit_inventory()
    def test_571_06_delete_signed_floor_row_hold(self):
        self.consumer().consume(self.nonce(57107),self.zero)
        with closing(sqlite3.connect(self.historical)) as db:db.execute('DELETE FROM consumed_inventory');db.commit()
        with self.assertRaises(Hold):self.authority.audit_inventory()
    def test_571_07_corrupt_inventory_signature_hold(self):
        self.consumer().consume(self.nonce(57108),self.zero)
        with closing(sqlite3.connect(self.historical)) as db:db.execute("UPDATE consumed_inventory SET tip=?",('f'*64,));db.commit()
        with self.assertRaises(Hold):self.authority.audit_inventory()
    def test_571_08_rollback_all_detected_by_surviving_pin(self):
        self.consumer().consume(self.nonce(57109),self.zero);p=self.inventory_pin()
        with closing(sqlite3.connect(self.historical)) as db:
            for t in ('consumed','originals','consumed_inventory'):db.execute(f'DELETE FROM {t}')
            db.commit()
        report=self.authority.audit_inventory()
        self.assertEqual(report['ordinal'],0)
        with self.assertRaises(Hold):p.verify(report)
    def test_571_09_rollback_all_without_pin_counterexample(self):
        self.consumer().consume(self.nonce(57110),self.zero)
        with closing(sqlite3.connect(self.historical)) as db:
            for t in ('consumed','originals','consumed_inventory'):db.execute(f'DELETE FROM {t}')
            db.commit()
        self.assertEqual(self.authority.audit_inventory()['ordinal'],0)
    def test_571_10_real_process_kill_before_floor_insert(self):
        n=self.nonce(57111);req=self.consumer()._request(n)
        child=multiprocessing.get_context('fork').Process(target=die_before_inventory,args=(self.authority,req))
        child.start();child.join(8)
        if child.is_alive():child.kill();child.join();self.fail('child hung')
        self.assertEqual(child.exitcode,71)
        self.assertEqual(self.authority.audit_inventory()['ordinal'],0)
        self.consumer().consume(n,self.zero)
        self.assertEqual(self.authority.audit_inventory()['ordinal'],1)
    def test_571_11_exception_before_floor_insert(self):
        n=self.nonce(57112)
        with self.assertRaises(Hold):self.authority.issue_atomic(self.consumer()._request(n),
            before_inventory=lambda:(_ for _ in ()).throw(Hold('injected crash')))
        self.assertEqual(self.authority.audit_inventory()['ordinal'],0)
    def test_571_12_duplicate_nonce_no_extra_entry(self):
        n=self.nonce(57113);self.consumer().consume(n,self.zero)
        with self.assertRaises(Hold):self.authority.issue_atomic(self.consumer()._request(n))
        self.assertEqual(self.authority.audit_inventory()['ordinal'],1)
    def test_571_13_corrupted_receipt_digest_hold(self):
        self.consumer().consume(self.nonce(57114),self.zero)
        with closing(sqlite3.connect(self.historical)) as db:
            db.execute('UPDATE originals SET response_digest=?',('f'*64,));db.commit()
        with self.assertRaises(Hold):self.authority.audit_inventory()
    def test_571_14_forged_external_report_rejected(self):
        self.consumer().consume(self.nonce(57115),self.zero)
        p=self.inventory_pin();report=copy.deepcopy(self.authority.audit_inventory())
        report['certificates'][0]['body']['nonce']='f'*64
        with self.assertRaises(Hold):p.verify(report)
    def test_571_15_wrong_pin_rejected(self):
        self.consumer().consume(self.nonce(57116),self.zero)
        report=self.authority.audit_inventory()
        with self.assertRaises(Hold):PinnedInventory571(self.authority.body['operator_public'],self.pin,
            self.floor_tip,1,'f'*64).verify(report)
    def test_571_16_recovery_no_reconsume(self):
        n=self.nonce(57117);self.interrupt(n)
        tip=self.consumer().recover(n,self.pending(n))
        self.assertEqual(self.consumer().verify_consumed(tip)['count'],1)
        self.assertEqual(self.authority.audit_inventory()['ordinal'],1)
    def test_571_17_unsigned_inventory_update_rejected(self):
        self.consumer().consume(self.nonce(57118),self.zero)
        with closing(sqlite3.connect(self.historical)) as db:
            db.execute("UPDATE consumed_inventory SET nonce=?",('1'*64,));db.commit()
        with self.assertRaises(Hold):self.authority.audit_inventory()

if __name__=='__main__':
    names=sorted(x for x in vars(Inventory571Tests) if x.startswith('test_571_'))
    suite=unittest.TestSuite(Inventory571Tests(n) for n in names)
    result=unittest.TextTestRunner(verbosity=2).run(suite)
    raise SystemExit(not result.wasSuccessful())