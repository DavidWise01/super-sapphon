"""SAPPHON-567 durable local receipt consumption qualification."""
import json, tempfile, unittest, sqlite3
from contextlib import closing
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from succession492 import ZERO, Hold, digest, certified, public
from consume567 import FloorConsumption567
from certificate565 import PROTO as FLOOR_PROTO
from live566 import FLOOR_PROTO as LIVE_PROTO
from remote559 import PROTO as HISTORY_PROTO

class Consume567Tests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup)
        self.path=Path(self.temp.name)/'consumption.sqlite'
        self.operator=Ed25519PrivateKey.generate();self.pk=public(self.operator)
        self.enrollment='a'*64;self.inventory='b'*64
        self.floor=certified(self.operator,{'protocol':FLOOR_PROTO,'enrollment':self.enrollment,
            'sequence':1,'previous':ZERO,'inventory_digest':self.inventory,'count':0})
        self.tip=digest(self.floor)
        self.j=FloorConsumption567(self.path,self.pk,self.tip,self.inventory,self.enrollment)
        self.empty=digest([]);self.nonce='c'*64;self.request='d'*64
    def signed(self,nonce=None,request=None):
        n=nonce or self.nonce;r=request or self.request
        history=certified(self.operator,{'protocol':HISTORY_PROTO,'nonce':n,'request_digest':r})
        return certified(self.operator,{'protocol':LIVE_PROTO,'nonce':n,'request_digest':r,
            'historical_receipt':history,'enrollment_pin':self.enrollment,
            'floor_tip':self.tip,'floor_certificate':self.floor})
    def reserve(self):return self.j.reserve(self.nonce,self.request,self.empty)
    def complete(self):
        pin=self.reserve();return self.j.commit(self.nonce,self.signed(),pin)
    def test_01_empty_pinned(self):self.assertEqual(self.j.verify(self.empty)['count'],0)
    def test_02_reserve_remains_hold(self):
        pin=self.reserve()
        with self.assertRaises(Hold):self.j.verify(pin)
    def test_03_complete_receipt(self):self.assertEqual(self.j.verify(self.complete())['count'],1)
    def test_04_restart_replay_denied(self):
        tip=self.complete();self.j=FloorConsumption567(self.path,self.pk,self.tip,self.inventory,self.enrollment)
        self.j.verify(tip)
        with self.assertRaises(Hold):self.j.reserve(self.nonce,self.request,tip)
    def test_05_stale_inventory_pin_denied(self):
        self.reserve()
        with self.assertRaises(Hold):self.j.audit(self.empty)
    def test_06_changed_receipt_denied(self):
        pin=self.reserve();bad=self.signed();bad['body']['nonce']='f'*64
        with self.assertRaises(Hold):self.j.commit(self.nonce,bad,pin)
    def test_07_wrong_operator_denied(self):
        pin=self.reserve();bad=self.signed();bad['signature']='0'*128
        with self.assertRaises(Hold):self.j.commit(self.nonce,bad,pin)
    def test_08_wrong_request_denied(self):
        pin=self.reserve()
        with self.assertRaises(Hold):self.j.commit(self.nonce,self.signed(request='f'*64),pin)
    def test_09_missing_row_pin_survives(self):
        tip=self.complete()
        with closing(sqlite3.connect(self.path)) as db:db.execute('DELETE FROM consumption');db.commit()
        with self.assertRaises(Hold):self.j.verify(tip)
    def test_10_corrupt_response_denied(self):
        tip=self.complete()
        with closing(sqlite3.connect(self.path)) as db:
            db.execute("UPDATE consumption SET response=?",(b'{}',));db.commit()
        with self.assertRaises(Hold):self.j.verify(tip)
    def test_11_wrong_floor_on_restart(self):
        tip=self.complete();self.j=FloorConsumption567(self.path,self.pk,'f'*64,self.inventory,self.enrollment)
        with self.assertRaises(Hold):self.j.verify(tip)
    def test_12_no_external_pin_denied(self):
        with self.assertRaises(Hold):self.j.audit(None)
    def test_13_pending_not_repaired(self):
        tip=self.reserve();self.j=FloorConsumption567(self.path,self.pk,self.tip,self.inventory,self.enrollment)
        with self.assertRaises(Hold):self.j.verify(tip)
        with self.assertRaises(Hold):self.j.reserve(self.nonce,self.request,tip)
    def test_14_substituted_floor_certificate(self):
        pin=self.reserve();bad=self.signed();bad['body']['floor_certificate']=certified(self.operator,{'wrong':'floor'})
        bad=certified(self.operator,bad['body'])
        with self.assertRaises(Hold):self.j.commit(self.nonce,bad,pin)
    def test_15_joint_reset_counterexample(self):
        self.complete()
        with closing(sqlite3.connect(self.path)) as db:db.execute('DELETE FROM consumption');db.commit()
        # Losing the external pin cannot establish historical continuity.
        self.assertEqual(self.j.verify(self.empty)['count'],0)

if __name__=='__main__':unittest.main(verbosity=2)