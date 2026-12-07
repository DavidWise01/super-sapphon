"""SAPPHON-597: targeted read-only lost-adoption-response tests.

Run only selected test_597 cases. Inherited module directories must be
available on PYTHONPATH. Publication is not evidence of execution.
"""
import copy
import sqlite3
import unittest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from succession492 import Hold, ZERO, certified, digest, public
from test_adoption596 import Adoption596Tests
from readback597 import acquire_committed, verify_recovered_adoption, PROTO


class Readback597Tests(Adoption596Tests):
    def prepared(self):
        authorization, probe, readback, _ = self.ready()
        adopted = self.adopt(authorization, probe, readback)
        return authorization, probe, readback, adopted

    def query(self, authorization, probe, nonce='f'*64, overrides=None):
        body = {'protocol': PROTO, 'operation': 'recover_adoption',
            'nonce': nonce,
            'original_authorization_hash': digest(authorization),
            'original_probe_hash': digest(probe),
            'expected_predecessor_adoption_tip': ZERO,
            'expected_predecessor_recovery_tip': ZERO,
            'enrollment_digest': digest(self.cp)}
        body.update(overrides or {})
        return certified(self.verifier, body)

    def acquire_adoption(self, authorization, probe, readback, query=None):
        query = query or self.query(authorization, probe)
        return acquire_committed(
            self.adopt_path, authorization, probe, readback, query,
            self.adopter, public(self.witness), public(self.verifier),
            digest(self.cp), ZERO, ZERO)

    def test_597_01_original_adoption_exact(self):
        auth, probe, readback, adopted = self.prepared()
        q = self.query(auth, probe)
        result = self.acquire_adoption(auth, probe, readback, q)
        self.assertEqual(result['original_adoption'], adopted)
        self.assertEqual(result['original_recovery_certificate'],
                         readback['original_recovery_certificate'])
        self.assertEqual(verify_recovered_adoption(
            q, result, public(self.adopter), ZERO, digest(self.cp)), digest(adopted))

    def test_597_02_no_new_adoption_row(self):
        auth, probe, readback, _ = self.prepared()
        with sqlite3.connect(self.adopt_path) as db:
            before = db.execute('SELECT COUNT(*) FROM adoption596').fetchone()[0]
        self.acquire_adoption(auth, probe, readback)
        with sqlite3.connect(self.adopt_path) as db:
            after = db.execute('SELECT COUNT(*) FROM adoption596').fetchone()[0]
        self.assertEqual(before, after)

    def test_597_03_distinct_queries_same_original(self):
        auth, probe, readback, _ = self.prepared()
        a = self.acquire_adoption(auth, probe, readback, self.query(auth,probe,'f'*64))
        b = self.acquire_adoption(auth, probe, readback, self.query(auth,probe,'e'*64))
        self.assertEqual(a['original_adoption'], b['original_adoption'])
        self.assertNotEqual(a['probe_response'], b['probe_response'])

    def test_597_04_stale_adoption_predecessor_denied(self):
        auth, probe, readback, _ = self.prepared()
        q = self.query(auth,probe,overrides={'expected_predecessor_adoption_tip':'a'*64})
        with self.assertRaises(Hold):self.acquire_adoption(auth,probe,readback,q)

    def test_597_05_wrong_original_probe_hash_denied(self):
        auth, probe, readback, _ = self.prepared()
        q = self.query(auth,probe,overrides={'original_probe_hash':'b'*64})
        with self.assertRaises(Hold):self.acquire_adoption(auth,probe,readback,q)

    def test_597_06_foreign_readback_query_denied(self):
        auth, probe, readback, _ = self.prepared()
        q = self.query(auth,probe)
        forged = certified(Ed25519PrivateKey.generate(),q['body'])
        with self.assertRaises(Hold):self.acquire_adoption(auth,probe,readback,forged)

    def test_597_07_original_adoption_removed_denied(self):
        auth, probe, readback, _ = self.prepared()
        with sqlite3.connect(self.adopt_path) as db:
            db.execute('DELETE FROM adoption596')
        with self.assertRaises(Hold):self.acquire_adoption(auth,probe,readback)

    def test_597_08_corrupted_original_adoption_denied(self):
        auth, probe, readback, _ = self.prepared()
        with sqlite3.connect(self.adopt_path) as db:
            db.execute('UPDATE adoption596 SET signed_adoption=?',(b'{}',))
        with self.assertRaises(Hold):self.acquire_adoption(auth,probe,readback)

    def test_597_09_forged_recovered_receipt_denied(self):
        auth, probe, readback, _ = self.prepared()
        changed=copy.deepcopy(readback)
        changed['original_recovery_certificate']['body']['nonce']='a'*64
        with self.assertRaises(Hold):self.acquire_adoption(auth,probe,changed)

    def test_597_10_wrong_adopter_response_signature_denied(self):
        auth, probe, readback, _ = self.prepared()
        q=self.query(auth,probe)
        result=self.acquire_adoption(auth,probe,readback,q)
        result['probe_response']=certified(Ed25519PrivateKey.generate(),
                                           result['probe_response']['body'])
        with self.assertRaises(Hold):
            verify_recovered_adoption(q,result,public(self.adopter),ZERO,digest(self.cp))

    def test_597_11_missing_committed_successor_denied(self):
        auth, probe, readback, _ = self.ready()
        with self.assertRaises(Hold):self.acquire_adoption(auth,probe,readback)

    def test_597_12_restart_after_delivery_loss(self):
        auth, probe, readback, adopted=self.prepared()
        # Caller retained ZERO; delivery of the newly committed adopted tip
        # was interrupted. Do not reopen the writer with a false new highwater.
        result=self.acquire_adoption(auth,probe,readback)
        self.assertEqual(result['committed_adoption_tip'],digest(adopted))

if __name__=='__main__':
    names=sorted(n for n in vars(Readback597Tests) if n.startswith('test_597_'))
    outcome=unittest.TextTestRunner(verbosity=2).run(
        unittest.TestSuite(Readback597Tests(n) for n in names))
    raise SystemExit(0 if outcome.wasSuccessful() else 1)
