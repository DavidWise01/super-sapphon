import json
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric import ed25519
from succession492 import Hold, ZERO, public
from handoff532 import probe532
from test_external534 import External534Tests
from concurrent535 import Custodian535, Witness535
from external534 import ExternalTip534, recovery_probe, verify_recovery

class Concurrent535Tests(External534Tests):
    def setUp(self):
        super().setUp()
        self.c.close()
        self.wkey=ed25519.Ed25519PrivateKey.generate()
        self.wpath=Path(self.f.tmp.name)/'historical_witness.sqlite'
        self.witness=Witness535(self.wpath,self.wkey,public(self.outkey),self.f.tip)
        self.c=self.open()
    def open(self, allow_pending=False):
        # Parent setUp calls this before witness is constructed.
        if not hasattr(self,'witness'):
            return super().open(allow_pending)
        return Custodian535(self.f.path,self.f.new,public(self.f.old),public(self.f.origin),
            public(self.f.operator),public(self.f.remote),self.f.prior,self.external,
            self.witness,allow_pending=allow_pending)
    def tearDown(self):
        super().tearDown()
        self.witness.close()
    def test_19_signed_observation(self):
        self.take()
        self.assertEqual(self.witness.audit()['ordinal'],1)
        self.assertEqual(self.witness.audit()['external_pin_digest'],self.external.audit()['pin_tip'])
    def test_20_observed_restart(self):
        q,r=self.take();self.c.close();self.c=self.open()
        with self.assertRaises(Hold):self.c.consume(q)
    def test_21_local_external_rollback_detected_by_witness(self):
        self.take();self.c.db.execute('DELETE FROM consumed');self.external.db.execute('DELETE FROM pins')
        with self.assertRaises(Hold):self.c.assert_aligned()
    def test_22_witness_loss_detected(self):
        self.take();self.witness.db.execute('DELETE FROM observations')
        with self.assertRaises(Hold):self.c.assert_aligned()
    def test_23_witness_wrong_key(self):
        self.take();self.witness.key=ed25519.Ed25519PrivateKey.generate()
        with self.assertRaises(Hold):self.witness.audit()
    def test_24_pending_local_reconcile(self):
        q=probe532(self.f.origin,self.f.tip)
        with self.assertRaises(Hold):self.c.consume(q,interrupt_stage='local')
        with self.assertRaises(Hold):self.c.consume(probe532(self.f.origin,self.f.tip))
        self.c.close();self.c=self.open(allow_pending=True)
        self.c.reconcile_pending()
        self.assertEqual(self.witness.audit()['ordinal'],1)
    def test_25_pending_external_reconcile(self):
        q=probe532(self.f.origin,self.f.tip)
        with self.assertRaises(Hold):self.c.consume(q,interrupt_stage='external')
        self.c.close();self.c=self.open(allow_pending=True)
        self.c.reconcile_pending();self.assertEqual(self.witness.audit()['ordinal'],1)
        with self.assertRaises(Hold):self.c.consume(q)
    def test_26_no_pending_rejected(self):
        self.take()
        with self.assertRaises(Hold):self.c.reconcile_pending()
    def test_27_concurrent_unique(self):
        self.c.close()
        def task(_):
            # Separate SQLite connections and enrolled peer objects share paths, not connections.
            ext=ExternalTip534(self.external_path,self.outkey,public(self.f.new),self.f.tip)
            witness=Witness535(self.wpath,self.wkey,public(self.outkey),self.f.tip)
            c=Custodian535(self.f.path,self.f.new,public(self.f.old),public(self.f.origin),
                  public(self.f.operator),public(self.f.remote),self.f.prior,ext,witness)
            try:return c.consume(probe532(self.f.origin,self.f.tip))
            finally:c.close();ext.close();witness.close()
        with ThreadPoolExecutor(max_workers=5) as pool:
            receipts=list(pool.map(task,range(5)))
        self.c=self.open()
        self.assertEqual(self.c.audit_consumed()['count'],5)
        self.assertEqual(len({r['body']['nonce'] for r in receipts}),5)
    def test_28_concurrent_duplicate_nonce(self):
        self.c.close();q=probe532(self.f.origin,self.f.tip)
        def task(_):
            ext=ExternalTip534(self.external_path,self.outkey,public(self.f.new),self.f.tip)
            witness=Witness535(self.wpath,self.wkey,public(self.outkey),self.f.tip)
            c=Custodian535(self.f.path,self.f.new,public(self.f.old),public(self.f.origin),
                  public(self.f.operator),public(self.f.remote),self.f.prior,ext,witness)
            try:
                try:c.consume(q);return 'accepted'
                except Hold:return 'held'
            finally:c.close();ext.close();witness.close()
        with ThreadPoolExecutor(max_workers=4) as pool: outcomes=list(pool.map(task,range(4)))
        self.c=self.open()
        self.assertEqual(outcomes.count('accepted'),1)
        self.assertEqual(outcomes.count('held'),3)
    def test_29_readback_unchanged(self):
        q,r=self.take(); req=recovery_probe(self.f.origin,q,self.f.tip)
        before=(self.c.audit_consumed(),self.external.audit(),self.witness.audit())
        out=self.c.recovery_readback(req)
        self.assertEqual(verify_recovery(req,out,public(self.f.origin),public(self.f.new),
                                         self.external.audit()['pin_tip']),r)
        self.assertEqual(before,(self.c.audit_consumed(),self.external.audit(),self.witness.audit()))
    def test_30_three_ledger_rollback_counterexample(self):
        self.take();self.c.db.execute('DELETE FROM consumed');self.external.db.execute('DELETE FROM pins')
        self.witness.db.execute('DELETE FROM observations')
        self.assertEqual(self.c.assert_aligned()['count'],0)
    # Inherited SAPPHON-534 tests intentionally override divergent old API and joint rollback expectation.
    def test_09_interrupted_local_commit_hold(self):
        with self.assertRaises(Hold):self.c.consume(probe532(self.f.origin,self.f.tip),interrupt_stage='local')
        self.assertEqual(self.c.audit_consumed()['count'],1)
        self.assertEqual(self.witness.audit()['ordinal'],0)
        with self.assertRaises(Hold):self.c.consume(probe532(self.f.origin,self.f.tip))
    def test_10_explicit_reconcile_after_restart(self):
        with self.assertRaises(Hold):self.c.consume(probe532(self.f.origin,self.f.tip),interrupt_stage='local')
        self.c.close()
        with self.assertRaises(Hold):self.open()
        self.c=self.open(allow_pending=True);self.c.reconcile_pending()
        self.assertEqual(self.witness.audit()['ordinal'],1)
        self.take()
    def test_18_joint_rollback_counterexample(self):
        self.take();self.c.db.execute('DELETE FROM consumed');self.external.db.execute('DELETE FROM pins')
        with self.assertRaises(Hold):self.c.assert_aligned()

if __name__=='__main__':unittest.main()