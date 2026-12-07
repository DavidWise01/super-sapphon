"""SAPPHON-598 selected signed acceptance and consumption adversarial cases.

Run with all inherited SAPPHON module directories on PYTHONPATH.
Test publication does not establish independent administrative custody.
"""
import os
import sqlite3
import unittest
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from succession492 import Hold, ZERO, certified, digest, public
from test_readback597 import Readback597Tests
from accept598 import ExternalAcceptance598, verify_acceptance


class Acceptance598Tests(Readback597Tests):
    def setUp(self):
        super().setUp()
        self.keeper = Ed25519PrivateKey.generate()
        self.keeper_path = Path(self.temp.name) / 'keeper598.db'
        self.keeper_service = ExternalAcceptance598(
            self.keeper_path, self.keeper, public(self.adopter),
            public(self.verifier), digest(self.cp))

    def ready_598(self):
        auth, probe, source, adopted = self.prepared()
        q = self.query(auth, probe)
        recovered = self.acquire_adoption(auth, probe, source, q)
        return q, recovered, adopted

    def accept_598(self, q, recovered):
        return self.keeper_service.accept(q, recovered, ZERO, ZERO)

    def restart_598(self, tip):
        return ExternalAcceptance598(
            self.keeper_path, self.keeper, public(self.adopter),
            public(self.verifier), digest(self.cp), tip)

    def test_598_01_valid_one_use_acceptance(self):
        q, recovered, adopted = self.ready_598()
        receipt = self.accept_598(q, recovered)
        self.assertEqual(receipt['body']['adopted_tip'], digest(adopted))
        self.assertEqual(verify_acceptance(receipt, public(self.keeper),
            public(self.adopter), q, recovered, ZERO, ZERO, digest(self.cp)),
            digest(receipt))

    def test_598_02_restart_with_retained_highwater(self):
        q, recovered, _ = self.ready_598()
        receipt = self.accept_598(q, recovered)
        self.assertEqual(self.restart_598(digest(receipt)).audit()['count'], 1)

    def test_598_03_stale_highwater_denied(self):
        q, recovered, _ = self.ready_598()
        self.accept_598(q, recovered)
        with self.assertRaises(Hold):
            self.restart_598(ZERO)

    def test_598_04_duplicate_nonce_denied(self):
        q, recovered, _ = self.ready_598()
        self.accept_598(q, recovered)
        with self.assertRaises(Hold):
            self.keeper_service.accept(q, recovered,
                self.keeper_service.expected_tip, recovered['committed_adoption_tip'])

    def test_598_05_duplicate_adoption_different_query_denied(self):
        q, recovered, _ = self.ready_598()
        self.accept_598(q, recovered)
        q2 = certified(self.verifier, {**q['body'], 'nonce':'d'*64})
        envelope = certified(self.adopter, {**recovered['probe_response']['body'],
            'query_nonce':'d'*64, 'query_hash':digest(q2)})
        result = {**recovered, 'probe_response':envelope}
        with self.assertRaises(Hold):
            self.keeper_service.accept(q2, result, self.keeper_service.expected_tip,
                recovered['committed_adoption_tip'])

    def test_598_06_untrusted_verifier_denied(self):
        q, recovered, _ = self.ready_598()
        forged = certified(Ed25519PrivateKey.generate(),q['body'])
        with self.assertRaises(Hold):
            self.accept_598(forged, recovered)

    def test_598_07_substituted_adoption_denied(self):
        q, recovered, _ = self.ready_598()
        changed = {**recovered, 'original_adoption':{
            **recovered['original_adoption'],
            'body':{**recovered['original_adoption']['body'], 'ordinal':99}}}
        with self.assertRaises(Hold):
            self.accept_598(q, changed)

    def test_598_08_erased_acceptance_denied(self):
        q, recovered, _ = self.ready_598()
        receipt = self.accept_598(q, recovered)
        with sqlite3.connect(self.keeper_path) as db:
            db.execute('DELETE FROM accepted598')
        with self.assertRaises(Hold):
            self.restart_598(digest(receipt))

    def test_598_09_tampered_signed_receipt_denied(self):
        q, recovered, _ = self.ready_598()
        receipt = self.accept_598(q, recovered)
        with sqlite3.connect(self.keeper_path) as db:
            db.execute('UPDATE accepted598 SET receipt=?',(b'{}',))
        with self.assertRaises(Hold):
            self.restart_598(digest(receipt))

    def test_598_10_precommit_exception_rolls_back(self):
        q, recovered, _ = self.ready_598()
        self.keeper_service._interrupt = lambda _: (_ for _ in ()).throw(RuntimeError('cut'))
        with self.assertRaises(RuntimeError):
            self.accept_598(q, recovered)
        self.keeper_service._interrupt = lambda _: None
        self.assertEqual(self.keeper_service.audit()['count'],0)
        self.accept_598(q, recovered)

    def test_598_11_posix_hard_exit_before_commit(self):
        if not hasattr(os,'fork'):
            self.skipTest('POSIX fork required')
        q, recovered, _ = self.ready_598()
        pid = os.fork()
        if pid == 0:
            self.keeper_service._interrupt = lambda _: os._exit(77)
            try:self.accept_598(q,recovered)
            except BaseException:os._exit(99)
            os._exit(98)
        _,status = os.waitpid(pid,0)
        self.assertTrue(os.WIFEXITED(status))
        self.assertEqual(os.WEXITSTATUS(status),77)
        self.assertEqual(self.restart_598(ZERO).audit()['count'],0)

    def test_598_12_forged_keeper_signature_denied(self):
        q, recovered, _ = self.ready_598()
        receipt = self.accept_598(q,recovered)
        forged = certified(Ed25519PrivateKey.generate(),receipt['body'])
        with self.assertRaises(Hold):
            verify_acceptance(forged,public(self.keeper),public(self.adopter),
                q,recovered,ZERO,ZERO,digest(self.cp))

if __name__=='__main__':
    names = sorted(n for n in vars(Acceptance598Tests) if n.startswith('test_598_'))
    result = unittest.TextTestRunner(verbosity=2).run(
        unittest.TestSuite(Acceptance598Tests(n) for n in names))
    raise SystemExit(0 if result.wasSuccessful() else 1)
