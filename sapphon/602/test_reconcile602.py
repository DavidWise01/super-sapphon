"""SAPPHON-602: original 601 response-loss reconciliation tests.

Requires native 492..601 inherited PYTHONPATH. Cases are authored for native
qualification; Git publication alone is not an execution PASS.
"""
import os
import sqlite3
import unittest
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from dual_witness600 import Hold, ZERO, pub, sha, sign
from test_original_readback601 import Integration601Tests
from reconcile602 import (PROTO, recover_committed602,
    verify_recovery602, verify_dual_recovery602)


class Reconciliation602Tests(Integration601Tests):
    def signed_recovery_probe(self, service, original_query, nonce):
        return sign(self.verifier, dict(
            protocol=PROTO, operation="recover", identity=service.witness.identity,
            nonce=nonce, original_request_hash=sha(original_query),
            expected_witness_tip=service.witness.expected_tip,
            expected_predecessor_transcript_tip=ZERO,
            enrollment_digest=sha(self.cp)))

    def recover_from(self, service, original_query, probe, previous=ZERO):
        return recover_committed602(
            service.witness.path, original_query, probe,
            service.witness.key, service.witness.pk, pub(self.verifier),
            pub(self.keeper), service.witness.identity, sha(self.cp),
            service.witness.expected_tip, previous)

    def prepared602(self):
        source, ca, cb, sa, sb, qa, qb, ra, rb = self.run_pair()
        pa = self.signed_recovery_probe(sa, qa, 'c'*64)
        pb = self.signed_recovery_probe(sb, qb, 'd'*64)
        rra = self.recover_from(sa, qa, pa)
        rrb = self.recover_from(sb, qb, pb)
        return source,ca,cb,sa,sb,qa,qb,ra,rb,pa,pb,rra,rrb

    def test_602_01_original_signed_bytes_preserved(self):
        src,ca,cb,sa,sb,qa,qb,ra,rb,pa,pb,rra,rrb=self.prepared602()
        self.assertEqual(rra['response'],ra['response'])
        self.assertEqual(rrb['response'],rb['response'])
        self.assertEqual(rra['original'],src['original'])
        self.assertEqual(rrb['original'],src['original'])

    def test_602_02_dual_verified_loss_reconciliation(self):
        src,ca,cb,sa,sb,qa,qb,ra,rb,pa,pb,rra,rrb=self.prepared602()
        result=verify_dual_recovery602(src,qa,pa,rra,qb,pb,rrb,ca,cb,
            pub(self.keeper),sha(self.cp),src['original_tip'],
            pub(self.key_a),pub(self.key_b),pub(self.verifier),
            'custodian-A','custodian-B',sha(ca),sha(cb),ZERO,ZERO)
        self.assertTrue(result['challenge_parity'])
        self.assertFalse(result['independent_custody_qualified'])

    def test_602_03_recovery_is_read_only(self):
        src,ca,cb,sa,sb,qa,qb,ra,rb,pa,pb,rra,rrb=self.prepared602()
        with sqlite3.connect(sa.witness.path) as db:
            self.assertEqual(db.execute('SELECT COUNT(*) FROM readback601').fetchone()[0],1)
        self.recover_from(sa,qa,pa)
        with sqlite3.connect(sa.witness.path) as db:
            self.assertEqual(db.execute('SELECT COUNT(*) FROM readback601').fetchone()[0],1)

    def test_602_04_different_probes_same_original(self):
        src,ca,cb,sa,sb,qa,qb,ra,rb,pa,pb,rra,rrb=self.prepared602()
        p2=self.signed_recovery_probe(sa,qa,'e'*64)
        r2=self.recover_from(sa,qa,p2)
        self.assertEqual(rra['response'],r2['response'])
        self.assertNotEqual(rra['recovery_envelope'],r2['recovery_envelope'])

    def test_602_05_stale_transcript_predecessor_denied(self):
        src,ca,cb,sa,sb,qa,qb,ra,rb,pa,pb,rra,rrb=self.prepared602()
        with self.assertRaises(Hold):
            self.recover_from(sa,qa,pa,'f'*64)

    def test_602_06_wrong_original_request_hash_denied(self):
        src,ca,cb,sa,sb,qa,qb,ra,rb,pa,pb,rra,rrb=self.prepared602()
        bad=sign(self.verifier,{**pa['body'],'original_request_hash':'f'*64})
        with self.assertRaises(Hold):self.recover_from(sa,qa,bad)

    def test_602_07_foreign_recovery_probe_signature_denied(self):
        src,ca,cb,sa,sb,qa,qb,ra,rb,pa,pb,rra,rrb=self.prepared602()
        bad=sign(Ed25519PrivateKey.generate(),pa['body'])
        with self.assertRaises(Hold):self.recover_from(sa,qa,bad)

    def test_602_08_missing_transcript_denied(self):
        src,ca,cb,sa,sb,qa,qb,ra,rb,pa,pb,rra,rrb=self.prepared602()
        with sqlite3.connect(sa.witness.path) as db:
            db.execute('DELETE FROM readback601')
        with self.assertRaises(Hold):self.recover_from(sa,qa,pa)

    def test_602_09_substituted_stored_response_denied(self):
        src,ca,cb,sa,sb,qa,qb,ra,rb,pa,pb,rra,rrb=self.prepared602()
        with sqlite3.connect(sa.witness.path) as db:
            db.execute('UPDATE readback601 SET response=?',(b'{}',))
        with self.assertRaises(Hold):self.recover_from(sa,qa,pa)

    def test_602_10_substituted_original_witness_denied(self):
        src,ca,cb,sa,sb,qa,qb,ra,rb,pa,pb,rra,rrb=self.prepared602()
        with sqlite3.connect(sa.witness.path) as db:
            db.execute('UPDATE witness600 SET original=?',(b'{}',))
        with self.assertRaises(Hold):self.recover_from(sa,qa,pa)

    def test_602_11_missing_second_witness_denied(self):
        src,ca,cb,sa,sb,qa,qb,ra,rb,pa,pb,rra,rrb=self.prepared602()
        with self.assertRaises(Hold):
            verify_dual_recovery602(src,qa,pa,rra,qb,pb,{},ca,cb,
                pub(self.keeper),sha(self.cp),src['original_tip'],
                pub(self.key_a),pub(self.key_b),pub(self.verifier),
                'custodian-A','custodian-B',sha(ca),sha(cb),ZERO,ZERO)

    def test_602_12_wrong_source_highwater_denied(self):
        src,ca,cb,sa,sb,qa,qb,ra,rb,pa,pb,rra,rrb=self.prepared602()
        with self.assertRaises(Hold):
            verify_dual_recovery602(src,qa,pa,rra,qb,pb,rrb,ca,cb,
                pub(self.keeper),sha(self.cp),'f'*64,
                pub(self.key_a),pub(self.key_b),pub(self.verifier),
                'custodian-A','custodian-B',sha(ca),sha(cb),ZERO,ZERO)

    def test_602_13_forged_original_recovered_response_denied(self):
        src,ca,cb,sa,sb,qa,qb,ra,rb,pa,pb,rra,rrb=self.prepared602()
        forged={**rra,'response':sign(Ed25519PrivateKey.generate(),rra['response']['body'])}
        with self.assertRaises(Hold):
            verify_recovery602(qa,pa,forged,pub(self.key_a),pub(self.verifier),
                'custodian-A',sha(self.cp),sha(ca),ZERO,src['original_tip'])

    def test_602_14_readback_after_process_restart(self):
        src,ca,cb,sa,sb,qa,qb,ra,rb,pa,pb,rra,rrb=self.prepared602()
        from original_readback601 import ChallengeWitness601
        reader=ChallengeWitness601(sa.witness,pub(self.verifier),ra['transcript_tip'])
        self.assertEqual(reader.audit()['challenge_count'],1)
        fresh=self.recover_from(sa,qa,pa)
        self.assertEqual(fresh['response'],ra['response'])

if __name__ == "__main__":
    cases=sorted(k for k in vars(Reconciliation602Tests) if k.startswith("test_602_"))
    result=unittest.TextTestRunner(verbosity=2).run(
        unittest.TestSuite(Reconciliation602Tests(n) for n in cases))
    raise SystemExit(0 if result.wasSuccessful() else 1)
