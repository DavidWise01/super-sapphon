"""SAPPHON-601: original-598 SQLite integration and dual one-use readback.

Requires the complete inherited SAPPHON-492..600 PYTHONPATH and cryptography.
Native cross-lineage test execution is pending until dependencies are mounted.
"""
import os
import sqlite3
import unittest
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from succession492 import ZERO, public, digest
from test_accept598 import Acceptance598Tests
from dual_witness600 import Witness600, Hold, sign, pub, sha
from original_readback601 import (ChallengeWitness601, PROTO,
    original598_readback, verify_pair601)


class Integration601Tests(Acceptance598Tests):
    def setUp(self):
        super().setUp()
        self.key_a=Ed25519PrivateKey.generate()
        self.key_b=Ed25519PrivateKey.generate()
        self.wa=Witness600(Path(self.temp.name)/'601-a.db',
            'custodian-A',self.key_a,public(self.keeper),digest(self.cp))
        self.wb=Witness600(Path(self.temp.name)/'601-b.db',
            'custodian-B',self.key_b,public(self.keeper),digest(self.cp))

    def prepare_601(self):
        q,recovered,_=self.ready_598()
        accepted=self.accept_598(q,recovered)
        tip=digest(accepted)
        original=original598_readback(self.keeper_path,tip,
            public(self.keeper),public(self.adopter),public(self.verifier),
            digest(self.cp))
        cert_a=self.wa.observe(original['original'],ZERO)
        cert_b=self.wb.observe(original['original'],ZERO)
        sa=ChallengeWitness601(self.wa,public(self.verifier))
        sb=ChallengeWitness601(self.wb,public(self.verifier))
        return original,cert_a,cert_b,sa,sb

    def challenge601(self, witness, nonce):
        return sign(self.verifier,dict(protocol=PROTO,operation='readback',
            identity=witness.witness.identity,nonce=nonce,
            expected_witness_tip=witness.witness.expected_tip,
            expected_transcript_tip=witness.expected_transcript_tip,
            enrollment_digest=digest(self.cp)))

    def run_pair(self):
        src,ca,cb,sa,sb=self.prepare_601()
        qa=self.challenge601(sa,'a'*64);qb=self.challenge601(sb,'b'*64)
        ra=sa.readback(qa);rb=sb.readback(qb)
        return src,ca,cb,sa,sb,qa,qb,ra,rb

    def verify_pair(self,data):
        source,ca,cb,sa,sb,qa,qb,ra,rb=data
        return verify_pair601(source,qa,ra,qb,rb,ca,cb,
            public(self.keeper),digest(self.cp),source['original_tip'],
            pub(self.key_a),pub(self.key_b),public(self.verifier),'custodian-A','custodian-B',
            sha(ca),sha(cb),ZERO,ZERO)

    def test_601_01_original_598_sqlite_parity(self):
        source,_,_,_,_=self.prepare_601()
        self.assertEqual(source['ordinal'],1)
        self.assertEqual(source['original_tip'],sha(source['original']))

    def test_601_02_signed_dual_readback(self):
        self.assertTrue(self.verify_pair(self.run_pair())['challenge_parity'])

    def test_601_03_one_use_nonce_replay_holds(self):
        _,_,_,sa,_,qa,_,_,_=self.run_pair()
        with self.assertRaises(Hold):sa.readback(qa)

    def test_601_04_persistent_transcript_restart(self):
        data=self.run_pair()
        _,_,_,sa,sb,_,_,ra,rb=data
        self.assertEqual(ChallengeWitness601(self.wa,public(self.verifier),
            ra['transcript_tip']).audit()['challenge_count'],1)
        self.assertEqual(ChallengeWitness601(self.wb,public(self.verifier),
            rb['transcript_tip']).audit()['challenge_count'],1)

    def test_601_05_rolled_back_readback_transcript_holds(self):
        data=self.run_pair();ra=data[7]
        with sqlite3.connect(self.wa.path) as db:
            db.execute('DELETE FROM readback601')
        with self.assertRaises(Hold):
            ChallengeWitness601(self.wa,public(self.verifier),ra['transcript_tip'])

    def test_601_06_altered_original_source_holds(self):
        source,*_=self.prepare_601()
        with sqlite3.connect(self.keeper_path) as db:
            db.execute('UPDATE accepted598 SET receipt=?',(b'{}',))
        with self.assertRaises(Hold):
            original598_readback(self.keeper_path,source['original_tip'],
                public(self.keeper),public(self.adopter),public(self.verifier),digest(self.cp))

    def test_601_07_missing_source_rejected(self):
        with self.assertRaises(Hold):
            original598_readback(self.keeper_path,'f'*64,
                public(self.keeper),public(self.adopter),public(self.verifier),digest(self.cp))

    def test_601_08_missing_second_witness_rejected(self):
        data=list(self.run_pair())
        data[8]={}
        with self.assertRaises((Hold,KeyError,TypeError)):
            self.verify_pair(data)

    def test_601_09_substituted_witness_signature_rejected(self):
        data=list(self.run_pair())
        data[6]=sign(Ed25519PrivateKey.generate(),data[6]['body'])
        with self.assertRaises(Hold):
            self.verify_pair(data)

    def test_601_10_wrong_source_tip_rejected(self):
        data=list(self.run_pair())
        data[0]={**data[0],'original_tip':'f'*64}
        with self.assertRaises(Hold):
            self.verify_pair(data)

    def test_601_11_precommit_exception_no_new_challenge(self):
        src,ca,cb,sa,sb=self.prepare_601()
        q=self.challenge601(sa,'c'*64)
        sa.interrupt=lambda _:(_ for _ in ()).throw(RuntimeError('interrupt'))
        with self.assertRaises(RuntimeError):sa.readback(q)
        self.assertEqual(sa.audit()['challenge_count'],0)

    def test_601_12_hard_exit_before_challenge_commit(self):
        if not hasattr(os,'fork'):self.skipTest('POSIX fork unavailable')
        src,ca,cb,sa,sb=self.prepare_601()
        q=self.challenge601(sa,'d'*64)
        pid=os.fork()
        if pid==0:
            sa.interrupt=lambda _:os._exit(77)
            try:sa.readback(q)
            except BaseException:os._exit(99)
            os._exit(98)
        _,status=os.waitpid(pid,0)
        self.assertTrue(os.WIFEXITED(status))
        self.assertEqual(os.WEXITSTATUS(status),77)
        self.assertEqual(sa.audit()['challenge_count'],0)


if __name__ == '__main__':
    names=sorted(n for n in vars(Integration601Tests) if n.startswith('test_601_'))
    result=unittest.TextTestRunner(verbosity=2).run(
        unittest.TestSuite(Integration601Tests(n) for n in names))
    raise SystemExit(0 if result.wasSuccessful() else 1)
