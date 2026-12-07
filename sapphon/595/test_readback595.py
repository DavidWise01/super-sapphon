"""SAPPHON-595 selected exact-receipt readback and adversarial tests.

Runs only dedicated test_595 methods; inherited SAPPHON modules must be on
PYTHONPATH. This test suite does NOT prove independent retention or hardware
power-loss durability.
"""
import copy
import os
import sqlite3
import unittest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from succession492 import Hold, ZERO, digest, public, certified
from test_recover594 import Recovery594Tests
from readback595 import readback_committed, verify_probe, PROTO


class Readback595Tests(Recovery594Tests):
    def prepare(self):
        original, prior = self.committed()
        authorization = self.authorization(original)
        recovery = self.s.recover_original(authorization)
        return original, prior, authorization, recovery

    def probe(self, authorization, nonce='e'*64, overrides=None):
        body={'protocol':PROTO,'operation':'readback_committed',
              'nonce':nonce,
              'original_recovery_request_hash':digest(authorization),
              'retained_predecessor_recovery_tip':ZERO,
              'expected_witness_tip':self.s.expected_tip,
              'expected_transcript_tip':self.s.expected_transcript_tip,
              'enrollment_digest':digest(self.cp)}
        body.update(overrides or {})
        return certified(self.verifier,body)

    def acquire(self, authorization, probe=None, predecessor=ZERO):
        probe=probe or self.probe(authorization)
        return readback_committed(
            self.path,authorization,probe,self.witness,
            public(self.cpkey),public(self.verifier),digest(self.cp),
            self.s.expected_tip,self.s.expected_transcript_tip,predecessor)

    def test_595_01_exact_original_receipt(self):
        original, prior, authorization, committed=self.prepare()
        p=self.probe(authorization)
        recovered=self.acquire(authorization,p)
        self.assertEqual(recovered['original_recovery_certificate'],committed['recovery_certificate'])
        self.assertEqual(recovered['original_response'],prior['response'])
        self.assertEqual(recovered['original_transcript'],prior['transcript_certificate'])
        self.assertEqual(verify_probe(p,authorization,recovered,public(self.witness),ZERO),
                         committed['recovery_tip'])

    def test_595_02_read_only_no_new_consumption(self):
        _,_,authorization,_=self.prepare()
        with sqlite3.connect(self.path) as db:
            before=[db.execute('SELECT COUNT(*) FROM '+table).fetchone()[0] for table
                    in ('recovery_receipts594','witness_challenges592','witness_transcript593')]
        self.acquire(authorization)
        with sqlite3.connect(self.path) as db:
            after=[db.execute('SELECT COUNT(*) FROM '+table).fetchone()[0] for table
                   in ('recovery_receipts594','witness_challenges592','witness_transcript593')]
        self.assertEqual(before,after)

    def test_595_03_fresh_probe_uses_same_original_receipt(self):
        _,_,authorization,_=self.prepare()
        a=self.acquire(authorization,self.probe(authorization,'e'*64))
        b=self.acquire(authorization,self.probe(authorization,'f'*64))
        self.assertEqual(a['original_recovery_certificate'],b['original_recovery_certificate'])
        self.assertNotEqual(a['probe_response'],b['probe_response'])

    def test_595_04_wrong_predecessor_denied(self):
        _,_,authorization,_=self.prepare()
        with self.assertRaises(Hold):
            self.acquire(authorization,self.probe(authorization,overrides={
                'retained_predecessor_recovery_tip':'f'*64}),predecessor='f'*64)

    def test_595_05_wrong_original_request_denied(self):
        _,_,authorization,_=self.prepare()
        with self.assertRaises(Hold):
            self.acquire(authorization,self.probe(authorization,overrides={
                'original_recovery_request_hash':'f'*64}))

    def test_595_06_foreign_probe_signer_denied(self):
        _,_,authorization,_=self.prepare()
        p=self.probe(authorization)
        bad=certified(Ed25519PrivateKey.generate(),p['body'])
        with self.assertRaises(Hold):self.acquire(authorization,bad)

    def test_595_07_deleted_receipt_denied(self):
        _,_,authorization,_=self.prepare()
        with sqlite3.connect(self.path) as db:
            db.execute('DELETE FROM recovery_receipts594')
        with self.assertRaises(Hold):self.acquire(authorization)

    def test_595_08_corrupted_original_receipt_denied(self):
        _,_,authorization,_=self.prepare()
        with sqlite3.connect(self.path) as db:
            db.execute('UPDATE recovery_receipts594 SET certificate=?',(b'{}',))
        with self.assertRaises(Hold):self.acquire(authorization)

    def test_595_09_substituted_response_denied(self):
        _,_,authorization,_=self.prepare()
        with sqlite3.connect(self.path) as db:
            db.execute('UPDATE witness_challenges592 SET response=?',(b'{}',))
        with self.assertRaises(Hold):self.acquire(authorization)

    def test_595_10_wrong_transcript_highwater_denied(self):
        _,_,authorization,_=self.prepare()
        p=self.probe(authorization,overrides={'expected_transcript_tip':'f'*64})
        with self.assertRaises(Hold):self.acquire(authorization,p)

    def test_595_11_lost_delivery_probe_after_restart(self):
        _,_,authorization,committed=self.prepare()
        # The independently saved predecessor is ZERO; successful receipt
        # was committed, but caller never adopted its new highwater.
        p=self.probe(authorization)
        self.assertEqual(self.acquire(authorization,p)['committed_recovery_tip'],
                         committed['recovery_tip'])

    def test_595_12_no_provisional_successor_denied(self):
        original,_=self.committed()
        authorization=self.authorization(original)
        with self.assertRaises(Hold):self.acquire(authorization)

if __name__=='__main__':
    names=sorted(n for n in vars(Readback595Tests) if n.startswith('test_595_'))
    outcome=unittest.TextTestRunner(verbosity=2).run(
        unittest.TestSuite(Readback595Tests(n) for n in names))
    raise SystemExit(0 if outcome.wasSuccessful() else 1)
