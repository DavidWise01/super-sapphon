"""SAPPHON-594: exact-original signed ack recovery qualification cases.

Selected test methods only; depends on the inherited SAPPHON Python modules.
"""
import os, sqlite3, unittest
from succession492 import Hold, ZERO, digest, public, certified
from test_witness592 import Witness592Tests
from recover594 import OriginalAckRecovery594, PROTO

class Recovery594Tests(Witness592Tests):
    def setUp(self):
        super().setUp()
        self.s=OriginalAckRecovery594(self.path,self.witness,public(self.cpkey),
            public(self.verifier),digest(self.cp))

    def committed(self):
        self.admitted()
        original=self.challenge()
        result=self.s.readback(original)
        return original,result

    def authorization(self, original, nonce='d'*64, overrides=None):
        body={'protocol':PROTO,'operation':'recover_original',
            'nonce':nonce,'original_nonce':original['body']['nonce'],
            'original_request_hash':digest(original),
            'expected_witness_tip':self.s.expected_tip,
            'expected_transcript_tip':self.s.expected_transcript_tip,
            'expected_recovery_tip':self.s.expected_recovery_tip,
            'enrollment_digest':digest(self.cp)}
        body.update(overrides or {})
        return certified(self.verifier,body)

    def restarted(self,recovery_tip):
        return OriginalAckRecovery594(self.path,self.witness,public(self.cpkey),
            public(self.verifier),digest(self.cp),self.s.expected_tip,
            self.s.expected_transcript_tip,recovery_tip)

    def test_594_01_original_bytes_recovered(self):
        original,completed=self.committed()
        request=self.authorization(original)
        recovered=self.s.recover_original(request)
        self.assertEqual(recovered['original_response'],completed['response'])
        self.assertEqual(recovered['original_transcript'],completed['transcript_certificate'])
        self.assertTrue(self.s.verify_recovery(request,recovered,recovered['recovery_tip']))

    def test_594_02_recovery_restart(self):
        original,_=self.committed()
        r=self.s.recover_original(self.authorization(original))
        self.assertEqual(self.restarted(r['recovery_tip']).audit()['recovery_count'],1)

    def test_594_03_stale_recovery_pin_holds(self):
        original,_=self.committed()
        self.s.recover_original(self.authorization(original))
        with self.assertRaises(Hold):self.restarted(ZERO)

    def test_594_04_recovery_replay_holds(self):
        original,_=self.committed()
        auth=self.authorization(original)
        self.s.recover_original(auth)
        with self.assertRaises(Hold):self.s.recover_original(auth)

    def test_594_05_forged_verifier_denied(self):
        original,_=self.committed()
        auth=self.authorization(original)
        forged=certified(type(self.verifier).generate(),auth['body'])
        with self.assertRaises(Hold):self.s.recover_original(forged)

    def test_594_06_wrong_original_hash_denied(self):
        original,_=self.committed()
        with self.assertRaises(Hold):
            self.s.recover_original(self.authorization(original,overrides={
                'original_request_hash':'f'*64}))

    def test_594_07_deleted_original_response_denied(self):
        original,_=self.committed()
        with sqlite3.connect(self.path) as db:
            db.execute('DELETE FROM witness_challenges592')
        with self.assertRaises(Hold):self.s.recover_original(self.authorization(original))

    def test_594_08_corrupted_recovery_certificate_denied(self):
        original,_=self.committed()
        r=self.s.recover_original(self.authorization(original))
        with sqlite3.connect(self.path) as db:
            db.execute('UPDATE recovery_receipts594 SET certificate=?',(b'{}',))
        with self.assertRaises(Hold):self.restarted(r['recovery_tip'])

    def test_594_09_exception_rollback(self):
        original,_=self.committed()
        auth=self.authorization(original)
        self.s._interrupt=lambda _:(_ for _ in ()).throw(RuntimeError('injected precommit'))
        with self.assertRaises(RuntimeError):self.s.recover_original(auth)
        self.s._interrupt=lambda _:None
        self.assertEqual(self.s.audit()['recovery_count'],0)
        self.s.recover_original(auth)

    def test_594_10_fork_exit_precommit(self):
        if not hasattr(os,'fork'):self.skipTest('POSIX fork required')
        original,_=self.committed()
        auth=self.authorization(original)
        pid=os.fork()
        if pid==0:
            self.s._interrupt=lambda _:os._exit(77)
            try:self.s.recover_original(auth)
            except BaseException:os._exit(99)
            os._exit(98)
        _,status=os.waitpid(pid,0)
        self.assertTrue(os.WIFEXITED(status))
        self.assertEqual(os.WEXITSTATUS(status),77)
        self.assertEqual(self.restarted(ZERO).audit()['recovery_count'],0)
        self.s.recover_original(auth)

if __name__=='__main__':
    cases=sorted(n for n in vars(Recovery594Tests) if n.startswith('test_594_'))
    suite=unittest.TestSuite(Recovery594Tests(n) for n in cases)
    result=unittest.TextTestRunner(verbosity=2).run(suite)
    raise SystemExit(0 if result.wasSuccessful() else 1)
