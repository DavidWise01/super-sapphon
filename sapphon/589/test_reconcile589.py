"""SAPPHON-589 one-use reconciliation adversarial tests (selected, no inheritance discovery)."""
import hashlib,json,sqlite3,sys,unittest
from contextlib import closing
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from succession492 import Hold,ZERO,public,certified,digest
from test_succession588 import Succession588Tests
from reconcile589 import PendingReconciliation589,PROTO

class Reconcile589Tests(Succession588Tests):
    def setUp(self):
        super().setUp()
        self.custody=PendingReconciliation589(self.root/'custody589.db',self.custodian_key,
            public(self.rkey),self.enrollment_tip,self.ftip,public(self.origin),public(self.fkey),ZERO)

    def pending(self):
        self._read('a'*64)
        self._recover()
        self._provision_stop()
        return self.latest()

    def latest(self):
        with closing(sqlite3.connect(self.pdb)) as db:
            a=db.execute('SELECT certificate,nonce,response_hash FROM recovery_anchors585 ORDER BY ordinal DESC LIMIT 1').fetchone()
        return json.loads(a[0]),a[1],a[2]

    def challenge(self,nonce='c'*64, override=None):
        anchor,recovery_nonce,sha=self.latest()
        d={'protocol':PROTO,'operation':'reconcile','nonce':nonce,
           'recovery_nonce':recovery_nonce,'anchor_digest':digest(anchor),
           'response_sha256':sha,'expected_custody_tip':self.custody.expected_tip,
           'enrollment_tip':self.enrollment_tip,'floor_tip':self.ftip}
        d.update(override or {})
        return certified(self.origin,d)

    def reconcile(self,challenge=None):
        return self.custody.reconcile(self.pdb,challenge or self.challenge())

    def test_01_original_pending_recovered(self):
        self.pending();r=self.reconcile();self.assertEqual(self.custody.check_source(self.pdb)['count'],1)
        self.assertEqual(r['body']['custody_tip'],self.custody.expected_tip)

    def test_02_replay_rejected(self):
        self.pending();challenge=self.challenge();self.reconcile(challenge)
        with self.assertRaises(Hold):self.reconcile(challenge)

    def test_03_restart_preserved(self):
        self.pending();self.reconcile();tip=self.custody.expected_tip
        reopened=PendingReconciliation589(self.custody.path,self.custodian_key,public(self.rkey),
            self.enrollment_tip,self.ftip,public(self.origin),public(self.fkey),tip)
        self.assertEqual(reopened.audit_reconciliation()['reconciliation_count'],1)
        self.assertEqual(reopened.check_source(self.pdb)['count'],1)

    def test_04_wrong_predecessor_denied(self):
        self.pending()
        with self.assertRaises(Hold):self.reconcile(self.challenge(override={'expected_custody_tip':'f'*64}))

    def test_05_forged_origin_denied(self):
        self.pending();c=self.challenge();c=certified(Ed25519PrivateKey.generate(),c['body'])
        with self.assertRaises(Hold):self.reconcile(c)

    def test_06_substituted_anchor_denied(self):
        self.pending()
        with closing(sqlite3.connect(self.pdb)) as db:
            db.execute('UPDATE recovery_anchors585 SET certificate=?',(b'{}',));db.commit()
        with self.assertRaises(Hold):self.reconcile()

    def test_07_corrupted_original_receipt_denied(self):
        self.pending();c=self.challenge()
        with closing(sqlite3.connect(self.pdb)) as db:
            db.execute('UPDATE recovery584 SET response=?',(b'{}',));db.commit()
        with self.assertRaises(Hold):self.reconcile(c)

    def test_08_missing_original_denied(self):
        self.pending();c=self.challenge()
        with closing(sqlite3.connect(self.pdb)) as db:
            db.execute('DELETE FROM recovery584');db.commit()
        with self.assertRaises(Hold):self.reconcile(c)

    def test_09_interruption_rolls_back_both_custody_rows(self):
        self.pending();c=self.challenge()
        self.custody._interrupt589=lambda _: (_ for _ in ()).throw(RuntimeError('before custody commit'))
        with self.assertRaises(RuntimeError):self.reconcile(c)
        self.custody._interrupt589=lambda _:None
        with closing(sqlite3.connect(self.custody.path)) as db:
            self.assertEqual(db.execute('SELECT COUNT(*) FROM pin_succession588').fetchone()[0],0)
            self.assertEqual(db.execute('SELECT COUNT(*) FROM reconciliation589').fetchone()[0],0)
        self.reconcile(c)

    def test_10_missing_custody_receipt_denied_after_restart(self):
        self.pending();self.reconcile();tip=self.custody.expected_tip
        with closing(sqlite3.connect(self.custody.path)) as db:
            db.execute('DELETE FROM pin_succession588');db.commit()
        with self.assertRaises(Hold):PendingReconciliation589(self.custody.path,self.custodian_key,
            public(self.rkey),self.enrollment_tip,self.ftip,public(self.origin),public(self.fkey),tip)

    def test_11_tampered_reconciliation_receipt_denied(self):
        self.pending();self.reconcile()
        with closing(sqlite3.connect(self.custody.path)) as db:
            db.execute('UPDATE reconciliation589 SET receipt=?',(b'{}',));db.commit()
        with self.assertRaises(Hold):self.custody.audit_reconciliation()

    def test_12_no_pending_refused(self):
        self._read('a'*64);self._provision_stop()
        req=certified(self.origin,{'protocol':PROTO,'operation':'reconcile','nonce':'c'*64,
            'recovery_nonce':'b'*64,'anchor_digest':'f'*64,'response_sha256':'a'*64,
            'expected_custody_tip':ZERO,'enrollment_tip':self.enrollment_tip,'floor_tip':self.ftip})
        with self.assertRaises(Hold):self.reconcile(req)

if __name__=='__main__':
    import argparse
    p=argparse.ArgumentParser();p.add_argument('--start',type=int,default=1);p.add_argument('--end',type=int,default=12)
    a=p.parse_args();names=[n for n in sorted(vars(Reconcile589Tests)) if n.startswith('test_') and a.start<=int(n.split('_')[1])<=a.end]
    result=unittest.TextTestRunner(verbosity=2).run(unittest.TestSuite(Reconcile589Tests(n) for n in names))
    sys.exit(0 if result.wasSuccessful() else 1)
