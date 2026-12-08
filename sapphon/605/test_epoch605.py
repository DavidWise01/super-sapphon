"""SAPPHON-605: multi-epoch dual-witness signed succession adversarial tests.

The suite uses actual Ed25519 signatures but fixture-generated source epochs;
native execution and independently administered original custody remain HOLD.
"""
import copy
import os
import sqlite3
import unittest

from admission603 import (Hold, ZERO, P598, P601, P602, canon, sha, sign, pub)
from test_admission603 import AdmissionTests
from epoch605 import EpochJournal605, verify_epoch


class MultiEpoch605Tests(AdmissionTests):
    def setUp(self):
        super().setUp()
        self.epochs = EpochJournal605(
            self.path.with_name('epochs605.sqlite'), self.acceptor, self.trust)

    def successor(self, previous, replay=False, reset=False, fork=False):
        """Original source and witness succession with independently signed epoch 2."""
        prior_source=sha(previous['source'])
        src_body=dict(previous['source']['body'])
        src_body.update(ordinal=2, previous_acceptance_tip=prior_source,
                        adopted_tip='9'*64,challenge_nonce='8'*64,
                        challenge_hash='7'*64)
        source=sign(self.keeper,src_body)
        bundle={'source':source,'source_tip':sha(source)}
        for side,key,nonce in [('a',self.a,'1'*64),('b',self.b,'2'*64)]:
            prior_witness=sha(previous[side]['witness_certificate'])
            identity=self.trust['identity_'+side]
            enrolled=pub(key)
            wc=sign(key,dict(
                protocol='SAPPHON-600-dual-witness-v1',
                identity=identity, ordinal=2,
                previous_witness_tip=prior_witness,
                source_tip=sha(source),
                source_previous_tip=prior_source,source_ordinal=2,
                enrollment_digest=self.trust['enrollment'],
                keeper_public=pub(self.keeper),witness_public=enrolled,
                original_sha256=sha(canon(source))))
            wt=sha(wc)
            if replay and side=='a': nonce=previous[side]['original_query']['body']['nonce']
            prior_transcript=ZERO if fork else sha(previous[side]['original_response'])
            q=sign(self.verifier,dict(
                protocol=P601,operation='readback',identity=identity,
                nonce=nonce,expected_witness_tip=wt,
                expected_transcript_tip=prior_transcript,
                enrollment_digest=self.trust['enrollment']))
            response=sign(key,dict(
                protocol=P601,operation='readback_result',identity=identity,
                ordinal=1 if reset else 2,nonce=nonce,query_hash=sha(q),
                original_sha256=sha(canon(source)),original_tip=sha(source),
                witness_tip=wt,previous_transcript_tip=prior_transcript,
                enrollment_digest=self.trust['enrollment']))
            probe_nonce=('3' if side=='a' else '4')*64
            probe=sign(self.verifier,dict(
                protocol=P602,operation='recover',identity=identity,
                nonce=probe_nonce,original_request_hash=sha(q),
                expected_witness_tip=wt,
                expected_predecessor_transcript_tip=prior_transcript,
                enrollment_digest=self.trust['enrollment']))
            envelope=sign(key,dict(
                protocol=P602,operation='recover_result',identity=identity,
                probe_nonce=probe_nonce,probe_hash=sha(probe),
                original_query_hash=sha(q),original_nonce=nonce,
                witness_tip=wt,previous_transcript_tip=prior_transcript,
                committed_transcript_tip=sha(response),
                exact_response_sha256=sha(canon(response)),
                exact_source_sha256=sha(canon(source)),
                source_tip=sha(source),enrollment_digest=self.trust['enrollment']))
            bundle[side]=dict(
                witness_certificate=wc,original_query=q,
                original_response=response,recovery_probe=probe,
                recovery_envelope=envelope,
                previous_transcript_tip=prior_transcript)
        return bundle

    def two_epochs(self):
        first=self.epochs.admit(self.bundle,ZERO)
        second=self.successor(self.bundle)
        signed=self.epochs.admit(second,sha(first))
        return first,second,signed

    def test_605_01_signed_two_epoch_succession(self):
        first,second,signed=self.two_epochs()
        self.assertEqual(self.epochs.audit()['count'],2)
        self.assertEqual(signed['body']['previous_source_tip'],sha(self.bundle['source']))

    def test_605_02_restart_with_external_tip(self):
        _,_,signed=self.two_epochs()
        restarted=EpochJournal605(
            self.epochs.path,self.acceptor,self.trust,sha(signed))
        self.assertEqual(restarted.audit()['count'],2)

    def test_605_03_stale_external_tip_denied(self):
        self.two_epochs()
        with self.assertRaises(Hold):
            EpochJournal605(self.epochs.path,self.acceptor,self.trust,ZERO)

    def test_605_04_source_fork_denied(self):
        first=self.epochs.admit(self.bundle,ZERO)
        bad=self.successor(self.bundle)
        bad['source']=sign(self.keeper,{**bad['source']['body'],
                                      'previous_acceptance_tip':'f'*64})
        bad['source_tip']=sha(bad['source'])
        with self.assertRaises(Hold):self.epochs.admit(bad,sha(first))

    def test_605_05_witness_a_predecessor_denied(self):
        first=self.epochs.admit(self.bundle,ZERO)
        bad=self.successor(self.bundle)
        bad['a']['witness_certificate']=sign(self.a,{
            **bad['a']['witness_certificate']['body'],
            'previous_witness_tip':'f'*64})
        with self.assertRaises(Hold):self.epochs.admit(bad,sha(first))

    def test_605_06_witness_b_predecessor_denied(self):
        first=self.epochs.admit(self.bundle,ZERO)
        bad=self.successor(self.bundle)
        bad['b']['witness_certificate']=sign(self.b,{
            **bad['b']['witness_certificate']['body'],
            'previous_witness_tip':'f'*64})
        with self.assertRaises(Hold):self.epochs.admit(bad,sha(first))

    def test_605_07_forged_source_signature_denied(self):
        first=self.epochs.admit(self.bundle,ZERO)
        bad=self.successor(self.bundle)
        bad['source']['signature']='0'*128
        with self.assertRaises(Hold):self.epochs.admit(bad,sha(first))

    def test_605_08_missing_witness_denied(self):
        first=self.epochs.admit(self.bundle,ZERO)
        bad=self.successor(self.bundle)
        del bad['b']
        with self.assertRaises(Hold):self.epochs.admit(bad,sha(first))

    def test_605_09_duplicate_second_epoch_denied(self):
        _,second,_=self.two_epochs()
        with self.assertRaises(Hold):
            self.epochs.admit(second,self.epochs.expected_tip)

    def test_605_10_deleted_epoch_denied(self):
        _,_,signed=self.two_epochs()
        with sqlite3.connect(self.epochs.path) as db:
            db.execute('DELETE FROM epochs605 WHERE ordinal=2')
        with self.assertRaises(Hold):
            EpochJournal605(self.epochs.path,self.acceptor,self.trust,sha(signed))

    def test_605_11_tampered_original_epoch_denied(self):
        _,_,signed=self.two_epochs()
        with sqlite3.connect(self.epochs.path) as db:
            db.execute('UPDATE epochs605 SET evidence=? WHERE ordinal=1',(b'{}',))
        with self.assertRaises(Hold):
            EpochJournal605(self.epochs.path,self.acceptor,self.trust,sha(signed))

    def test_605_12_precommit_exception_rolls_back(self):
        first=self.epochs.admit(self.bundle,ZERO)
        second=self.successor(self.bundle)
        self.epochs.interrupt=lambda _:(_ for _ in ()).throw(RuntimeError('cut'))
        with self.assertRaises(RuntimeError):self.epochs.admit(second,sha(first))
        self.assertEqual(self.epochs.audit()['count'],1)

    def test_605_13_hard_exit_before_second_commit(self):
        if not hasattr(os,'fork'):self.skipTest('POSIX fork required')
        first=self.epochs.admit(self.bundle,ZERO)
        second=self.successor(self.bundle)
        pid=os.fork()
        if pid==0:
            self.epochs.interrupt=lambda _:os._exit(77)
            try:self.epochs.admit(second,sha(first))
            except BaseException:os._exit(99)
            os._exit(98)
        _,status=os.waitpid(pid,0)
        self.assertTrue(os.WIFEXITED(status))
        self.assertEqual(os.WEXITSTATUS(status),77)
        self.assertEqual(self.epochs.audit()['count'],1)


    def test_605_14_signed_nonce_replay(self):
        first=self.epochs.admit(self.bundle,ZERO)
        with self.assertRaises(Hold):
            self.epochs.admit(self.successor(self.bundle,replay=True),sha(first))

    def test_605_15_signed_ordinal_reset(self):
        first=self.epochs.admit(self.bundle,ZERO)
        with self.assertRaises(Hold):
            self.epochs.admit(self.successor(self.bundle,reset=True),sha(first))

    def test_605_16_signed_transcript_fork(self):
        first=self.epochs.admit(self.bundle,ZERO)
        with self.assertRaises(Hold):
            self.epochs.admit(self.successor(self.bundle,fork=True),sha(first))

if __name__=='__main__':
    cases=sorted(k for k in vars(MultiEpoch605Tests) if k.startswith('test_605_'))
    outcome=unittest.TextTestRunner(verbosity=2).run(
        unittest.TestSuite(MultiEpoch605Tests(k) for k in cases))
    raise SystemExit(0 if outcome.wasSuccessful() else 1)
