"""SAPPHON-593 selected adversarial scenarios.

Requires inherited module directories on PYTHONPATH. Hard exits are process
interruptions, not power-cut or independently administered custody proofs.
"""
import os
import sqlite3
import unittest
from succession492 import Hold, ZERO, digest, public
from test_witness592 import Witness592Tests
from transcript593 import TranscriptWitness593

class Transcript593Tests(Witness592Tests):
    def setUp(self):
        super().setUp()
        self.s = TranscriptWitness593(self.path, self.witness, public(self.cpkey),
                    public(self.verifier), digest(self.cp))

    def restart(self, transcript_tip):
        return TranscriptWitness593(self.path, self.witness, public(self.cpkey),
                 public(self.verifier), digest(self.cp), self.s.expected_tip,
                 transcript_tip)

    def test_593_01_signed_transcript_readback(self):
        self.admitted()
        c = self.challenge()
        receipt = self.s.readback(c)
        self.assertTrue(self.s.verify_response(c, receipt, receipt['transcript_tip']))
        self.assertEqual(self.restart(receipt['transcript_tip']).audit()['transcript_count'], 1)

    def test_593_02_missing_transcript_row_holds(self):
        self.admitted()
        result = self.s.readback(self.challenge())
        with sqlite3.connect(self.path) as db:
            db.execute('DELETE FROM witness_transcript593')
        with self.assertRaises(Hold):
            self.restart(result['transcript_tip'])

    def test_593_03_missing_consumed_challenge_holds(self):
        self.admitted()
        result = self.s.readback(self.challenge())
        with sqlite3.connect(self.path) as db:
            db.execute('DELETE FROM witness_challenges592')
        with self.assertRaises(Hold):
            self.restart(result['transcript_tip'])

    def test_593_04_substituted_signed_response_holds(self):
        self.admitted()
        result = self.s.readback(self.challenge())
        with sqlite3.connect(self.path) as db:
            db.execute('UPDATE witness_challenges592 SET response=?', (b'{}',))
        with self.assertRaises(Hold):
            self.restart(result['transcript_tip'])

    def test_593_05_stale_external_transcript_tip_holds(self):
        self.admitted()
        self.s.readback(self.challenge())
        with self.assertRaises(Hold):
            self.restart(ZERO)

    def test_593_06_replayed_nonce_holds(self):
        self.admitted()
        c = self.challenge()
        self.s.readback(c)
        with self.assertRaises(Hold):
            self.s.readback(c)

    def test_593_07_precommit_interruption_atomic(self):
        self.admitted()
        c = self.challenge()
        self.s._interrupt = lambda point: (_ for _ in ()).throw(RuntimeError(point))
        with self.assertRaises(RuntimeError):
            self.s.readback(c)
        self.s._interrupt = lambda point: None
        self.assertEqual(self.s.audit()['transcript_count'], 0)
        self.assertEqual(self.s.audit()['challenges'], 0)
        self.s.readback(c)

    def test_593_08_two_challenges_chain(self):
        self.admitted()
        first = self.s.readback(self.challenge('c'*64))
        second = self.s.readback(self.challenge('d'*64))
        self.assertNotEqual(first['transcript_tip'], second['transcript_tip'])
        self.assertEqual(self.restart(second['transcript_tip']).audit()['transcript_count'],2)

    def test_593_09_wrong_previous_link_holds(self):
        self.admitted()
        self.s.readback(self.challenge())
        with sqlite3.connect(self.path) as db:
            db.execute('UPDATE witness_transcript593 SET previous=?', ('f'*64,))
        with self.assertRaises(Hold):
            self.s.audit()

    def test_593_10_fork_exit_before_commit(self):
        if not hasattr(os, 'fork'):
            self.skipTest('POSIX fork required')
        self.admitted()
        c = self.challenge()
        pid = os.fork()
        if pid == 0:
            self.s._interrupt = lambda point: os._exit(77)
            try: self.s.readback(c)
            except BaseException: os._exit(99)
            os._exit(98)
        got, status = os.waitpid(pid,0)
        self.assertEqual(got,pid)
        self.assertTrue(os.WIFEXITED(status))
        self.assertEqual(os.WEXITSTATUS(status),77)
        fresh = self.restart(ZERO)
        self.assertEqual(fresh.audit()['transcript_count'],0)
        self.assertEqual(fresh.audit()['challenges'],0)

if __name__ == '__main__':
    suite = unittest.TestSuite(Transcript593Tests(n) for n in sorted(
       k for k in vars(Transcript593Tests) if k.startswith('test_593_')))
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    raise SystemExit(0 if result.wasSuccessful() else 1)
