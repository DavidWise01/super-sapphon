"""SAPPHON-591 adversarial witness-checkpoint tests; run in existing 589 PYTHONPATH."""
import copy
import json
import unittest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from succession492 import Hold, ZERO, digest, public, certified
from test_reconcile589 import Reconcile589Tests
from highwater591 import issue, validate_chain, verify_retained, retain_create_only

class Highwater591Tests(Reconcile589Tests):
    def setUp(self):
        super().setUp()
        self.witness=Ed25519PrivateKey.generate()

    def witness_checkpoint(self):
        self.pending()
        self.reconcile()
        return issue(self.custody,self.pdb,self.witness)

    def verify(self, history, retained):
        return verify_retained(history,public(self.witness),retained,
            self.custody.path,self.custodian_key,public(self.rkey),self.enrollment_tip,
            self.ftip,public(self.origin),public(self.fkey),self.pdb)

    def test_591_01_signed_original_checkpoint(self):
        c=self.witness_checkpoint()
        self.assertEqual(self.verify([c],digest(c))['reconciliation_count'],1)

    def test_591_02_wrong_external_digest(self):
        c=self.witness_checkpoint()
        with self.assertRaises(Hold): self.verify([c],ZERO)

    def test_591_03_substituted_witness_signature(self):
        c=self.witness_checkpoint()
        evil=certified(Ed25519PrivateKey.generate(),c['body'])
        with self.assertRaises(Hold): self.verify([evil],digest(evil))

    def test_591_04_reconciliation_count_rollback(self):
        c=self.witness_checkpoint()
        changed=copy.deepcopy(c['body'])
        changed['reconciliation_count']=0
        wrong=certified(self.witness,changed)
        with self.assertRaises(Hold): self.verify([wrong],digest(wrong))

    def test_591_05_signed_successor_and_fork_denial(self):
        c=self.witness_checkpoint()
        d=issue(self.custody,self.pdb,self.witness,[c])
        self.assertEqual(validate_chain([c,d],public(self.witness))['ordinal'],2)
        wrong=certified(self.witness,{**d['body'],'previous_checkpoint':ZERO})
        with self.assertRaises(Hold): validate_chain([c,wrong],public(self.witness))

    def test_591_06_truncated_history_denied(self):
        c=self.witness_checkpoint()
        d=issue(self.custody,self.pdb,self.witness,[c])
        with self.assertRaises(Hold): self.verify([d],digest(d))

    def test_591_07_missing_receipt_denied(self):
        import sqlite3
        c=self.witness_checkpoint()
        with sqlite3.connect(self.custody.path) as db:
            db.execute('DELETE FROM reconciliation589')
        with self.assertRaises(Hold): self.verify([c],digest(c))

    def test_591_08_create_only_no_overwrite(self):
        c=self.witness_checkpoint()
        path=self.root/'checkpoint591.json'
        self.assertEqual(retain_create_only(path,c),digest(c))
        with self.assertRaises(FileExistsError): retain_create_only(path,c)

if __name__=='__main__':
    suite=unittest.TestSuite(Highwater591Tests(n) for n in sorted(
        n for n in vars(Highwater591Tests) if n.startswith('test_591_')))
    outcome=unittest.TextTestRunner(verbosity=2).run(suite)
    raise SystemExit(0 if outcome.wasSuccessful() else 1)
