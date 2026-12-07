"""SAPPHON-599 adversarial cases: exact keeper acceptance after lost delivery.

Selected tests only. Native repository dependency-chain execution is required
before a PASS claim; publication alone does not prove qualification.
"""
import copy
import sqlite3
import unittest

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from succession492 import Hold, ZERO, certified, digest, public
from test_accept598 import Acceptance598Tests
from readback599 import acquire_original, verify_original_readback, PROTO


class Readback599Tests(Acceptance598Tests):
    def ready_599(self):
        original_query, recovered, _ = self.ready_598()
        receipt = self.accept_598(original_query, recovered)
        return original_query, recovered, receipt

    def query_599(self, original_query, nonce='e'*64, override=None):
        body = {'protocol': PROTO,
                'operation': 'recover_committed_acceptance',
                'nonce': nonce,
                'original_query_hash': digest(original_query),
                'expected_previous_acceptance_tip': ZERO,
                'expected_previous_adoption_tip': ZERO,
                'enrollment_digest': digest(self.cp)}
        body.update(override or {})
        return certified(self.verifier, body)

    def lookup_599(self, original_query, recovered, query=None):
        q = query or self.query_599(original_query)
        return acquire_original(self.keeper_path, original_query, recovered, q,
            self.keeper, public(self.adopter), public(self.verifier),
            digest(self.cp), ZERO, ZERO)

    def test_599_01_exact_original_keeper_receipt(self):
        original, recovered, committed = self.ready_599()
        q = self.query_599(original)
        found = self.lookup_599(original, recovered, q)
        self.assertEqual(found['original_acceptance'], committed)
        self.assertEqual(verify_original_readback(q, original, recovered, found,
            public(self.keeper), public(self.adopter), digest(self.cp),
            ZERO, ZERO), digest(committed))

    def test_599_02_lookup_does_not_consume_another_slot(self):
        original, recovered, _ = self.ready_599()
        with sqlite3.connect(self.keeper_path) as db:
            before = db.execute('SELECT COUNT(*) FROM accepted598').fetchone()[0]
        self.lookup_599(original, recovered)
        with sqlite3.connect(self.keeper_path) as db:
            after = db.execute('SELECT COUNT(*) FROM accepted598').fetchone()[0]
        self.assertEqual(before, after)

    def test_599_03_two_fresh_queries_same_original(self):
        original, recovered, _ = self.ready_599()
        a = self.lookup_599(original,recovered,self.query_599(original,'e'*64))
        b = self.lookup_599(original,recovered,self.query_599(original,'f'*64))
        self.assertEqual(a['original_acceptance'], b['original_acceptance'])
        self.assertNotEqual(a['response_envelope'], b['response_envelope'])

    def test_599_04_foreign_verifier_denied(self):
        original, recovered, _ = self.ready_599()
        q = self.query_599(original)
        substituted = certified(Ed25519PrivateKey.generate(), q['body'])
        with self.assertRaises(Hold):
            self.lookup_599(original, recovered, substituted)

    def test_599_05_unknown_predecessor_denied(self):
        original, recovered, _ = self.ready_599()
        q = self.query_599(original,override={
            'expected_previous_acceptance_tip': 'a'*64})
        with self.assertRaises(Hold):
            acquire_original(self.keeper_path,original,recovered,q,
                self.keeper,public(self.adopter),public(self.verifier),
                digest(self.cp),'a'*64,ZERO)

    def test_599_06_wrong_original_query_hash_denied(self):
        original, recovered, _ = self.ready_599()
        q = self.query_599(original,override={'original_query_hash':'f'*64})
        with self.assertRaises(Hold):
            self.lookup_599(original,recovered,q)

    def test_599_07_deleted_committed_acceptance_denied(self):
        original, recovered, _ = self.ready_599()
        with sqlite3.connect(self.keeper_path) as db:
            db.execute('DELETE FROM accepted598')
        with self.assertRaises(Hold):
            self.lookup_599(original,recovered)

    def test_599_08_modified_original_acceptance_denied(self):
        original, recovered, _ = self.ready_599()
        with sqlite3.connect(self.keeper_path) as db:
            db.execute('UPDATE accepted598 SET receipt=?',(b'{}',))
        with self.assertRaises(Hold):
            self.lookup_599(original,recovered)

    def test_599_09_modified_original_adoption_denied(self):
        original, recovered, _ = self.ready_599()
        with sqlite3.connect(self.keeper_path) as db:
            db.execute('UPDATE accepted598 SET original_adoption=?',(b'{}',))
        with self.assertRaises(Hold):
            self.lookup_599(original,recovered)

    def test_599_10_modified_original_readback_denied(self):
        original, recovered, _ = self.ready_599()
        with sqlite3.connect(self.keeper_path) as db:
            db.execute('UPDATE accepted598 SET readback_envelope=?',(b'{}',))
        with self.assertRaises(Hold):
            self.lookup_599(original,recovered)

    def test_599_11_forged_response_envelope_denied(self):
        original, recovered, _ = self.ready_599()
        q = self.query_599(original)
        found = self.lookup_599(original,recovered,q)
        found['response_envelope'] = certified(
            Ed25519PrivateKey.generate(),found['response_envelope']['body'])
        with self.assertRaises(Hold):
            verify_original_readback(q,original,recovered,found,
                public(self.keeper),public(self.adopter),digest(self.cp),
                ZERO,ZERO)

    def test_599_12_uncommitted_keeper_acceptance_denied(self):
        original, recovered, _ = self.ready_598()
        with self.assertRaises(Hold):
            self.lookup_599(original,recovered)

if __name__ == '__main__':
    names = sorted(n for n in vars(Readback599Tests) if n.startswith('test_599_'))
    outcome = unittest.TextTestRunner(verbosity=2).run(
        unittest.TestSuite(Readback599Tests(n) for n in names))
    raise SystemExit(0 if outcome.wasSuccessful() else 1)
