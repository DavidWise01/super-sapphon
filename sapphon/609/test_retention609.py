"""SAPPHON-609: native signed retained-607/608 history adversarial tests.

Real SQLite 607 and 609 journals; signed fixture 598/605/606 artifacts.
Separate local signing keys do not qualify independently administered custody.
"""
import os
import sqlite3
import unittest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from succession492 import ZERO, Hold, canonical, digest, certified, public
from test_recover608 import Recovery608Tests
from recover608 import recover_original608, PROTO as P608
from retention609 import RetainedHighwater609, verify_custody609


class Retention609Tests(Recovery608Tests):
    def setUp(self):
        super().setUp()
        self.custodian=Ed25519PrivateKey.generate()
        self.custody_path=self.path.with_name("custody609.sqlite")
        self.keeper=RetainedHighwater609(
            self.custody_path,self.custodian,public(self.acquirer),
            public(self.verifier),self.enrollment,batch_size=1)

    def retain_once(self):
        r=self.recover()
        receipt=self.keeper.retain(self.q,self.probe,r,ZERO,ZERO)
        return r,receipt

    def test_609_01_signed_original_acquisition_retained(self):
        r,receipt=self.retain_once()
        self.assertEqual(receipt["body"]["original_acquisition_tip"],self.tip)
        self.assertEqual(verify_custody609(
            receipt,public(self.custodian),ZERO,ZERO,self.q,self.probe,r,
            public(self.acquirer),public(self.verifier),self.enrollment),
            digest(receipt))

    def test_609_02_restart_with_retained_tip(self):
        r,receipt=self.retain_once()
        restored=RetainedHighwater609(self.custody_path,self.custodian,
            public(self.acquirer),public(self.verifier),self.enrollment,
            digest(receipt),batch_size=1)
        self.assertEqual(restored.audit()["count"],1)
        self.assertEqual(restored.audit()["last_original"],self.tip)

    def test_609_03_stale_external_highwater_rejected(self):
        self.retain_once()
        with self.assertRaises(Hold):
            RetainedHighwater609(self.custody_path,self.custodian,
                public(self.acquirer),public(self.verifier),self.enrollment,ZERO)

    def test_609_04_deleted_original_retention_rejected(self):
        r,receipt=self.retain_once()
        with sqlite3.connect(self.custody_path) as db:
            db.execute("DELETE FROM retained609")
        with self.assertRaises(Hold):
            RetainedHighwater609(self.custody_path,self.custodian,
                public(self.acquirer),public(self.verifier),self.enrollment,digest(receipt))

    def test_609_05_mutated_original_receipt_rejected(self):
        r,receipt=self.retain_once()
        with sqlite3.connect(self.custody_path) as db:
            db.execute("UPDATE retained609 SET recovered=?",(b'{}',))
        with self.assertRaises(Hold):self.keeper.audit()

    def test_609_06_forged_recovery_envelope_rejected(self):
        r=self.recover()
        r["recovery_envelope"]=certified(Ed25519PrivateKey.generate(),
                                         r["recovery_envelope"]["body"])
        with self.assertRaises(Hold):
            self.keeper.retain(self.q,self.probe,r,ZERO,ZERO)

    def test_609_07_forged_custody_receipt_rejected(self):
        r,receipt=self.retain_once()
        forged=certified(Ed25519PrivateKey.generate(),receipt["body"])
        with self.assertRaises(Hold):
            verify_custody609(forged,public(self.custodian),ZERO,ZERO,
                self.q,self.probe,r,public(self.acquirer),
                public(self.verifier),self.enrollment)

    def test_609_08_duplicate_original_acquisition_rejected(self):
        self.retain_once()
        with self.assertRaises(Hold):
            self.keeper.retain(self.q,self.probe,self.recover(),
                               self.keeper.expected_tip,ZERO)

    def test_609_09_stale_custodian_predecessor_rejected(self):
        self.retain_once()
        with self.assertRaises(Hold):
            self.keeper.retain(self.q,self.probe,self.recover(),ZERO,self.tip)

    def test_609_10_different_signing_custodian_rejected(self):
        with self.assertRaises(Hold):
            RetainedHighwater609(self.custody_path,self.acquirer,
                public(self.acquirer),public(self.verifier),self.enrollment,ZERO)

    def test_609_11_precommit_interruption_atomic_rollback(self):
        self.keeper.interrupt=lambda _:(_ for _ in ()).throw(RuntimeError("cut"))
        with self.assertRaises(RuntimeError):
            self.keeper.retain(self.q,self.probe,self.recover(),ZERO,ZERO)
        self.assertEqual(self.keeper.audit()["count"],0)
        with sqlite3.connect(self.custody_path) as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM retained609").fetchone()[0],0)

    def test_609_12_posix_exit_before_commit(self):
        if not hasattr(os,"fork"):self.skipTest("POSIX os.fork required")
        r=self.recover()
        pid=os.fork()
        if pid==0:
            self.keeper.interrupt=lambda _:os._exit(77)
            try:self.keeper.retain(self.q,self.probe,r,ZERO,ZERO)
            except BaseException:os._exit(99)
            os._exit(98)
        _,status=os.waitpid(pid,0)
        self.assertTrue(os.WIFEXITED(status))
        self.assertEqual(os.WEXITSTATUS(status),77)
        self.assertEqual(self.keeper.audit()["count"],0)

    def test_609_13_two_cross_session_signed_successors(self):
        r1,receipt1=self.retain_once()
        q2=certified(self.verifier,{**self.q["body"],
            "nonce":"c"*64,"previous_acquisition_tip":self.tip})
        signed2=certified(self.acquirer,{**self.original_receipt["body"],
            "ordinal":2,"nonce":"c"*64,
            "previous_acquisition_tip":self.tip,"query_hash":digest(q2)})
        tip2=digest(signed2)
        with sqlite3.connect(self.path) as db:
            db.execute("INSERT INTO acquisition607 VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
                (2,self.tip,tip2,q2["body"]["nonce"],digest(q2),
                 digest(self.original),digest(self.receipt605),digest(self.receipt606),
                 canonical(self.original),canonical(self.receipt605),
                 canonical(self.receipt606),canonical(signed2)))
        p2=certified(self.verifier,{**self.probe["body"],
            "nonce":"d"*64,"original_query_hash":digest(q2),
            "expected_predecessor_acquisition_tip":self.tip})
        recovered2=recover_original608(self.path,q2,p2,self.acquirer,
            public(self.verifier),self.enrollment,self.tip,batch_size=1)
        # First original 607 evidence is retained before the original 607
        # successor is appended; retention is not a copy of the source journal.
        restarted=RetainedHighwater609(self.custody_path,self.custodian,
            public(self.acquirer),public(self.verifier),self.enrollment,
            digest(receipt1),batch_size=1)
        receipt2=restarted.retain(q2,p2,recovered2,digest(receipt1),self.tip)
        self.assertEqual(restarted.audit()["count"],2)
        self.assertEqual(restarted.audit()["last_original"],tip2)
        self.assertEqual(receipt2["body"]["previous_custody_tip"],digest(receipt1))

    def test_609_14_signature_key_substitution_on_restart_rejected(self):
        r,receipt=self.retain_once()
        with self.assertRaises(Hold):
            RetainedHighwater609(self.custody_path,Ed25519PrivateKey.generate(),
                public(self.acquirer),public(self.verifier),self.enrollment,
                digest(receipt),batch_size=1)


if __name__=="__main__":
    tests=sorted(n for n in vars(Retention609Tests) if n.startswith("test_609_"))
    result=unittest.TextTestRunner(verbosity=2).run(
        unittest.TestSuite(Retention609Tests(n) for n in tests))
    raise SystemExit(0 if result.wasSuccessful() else 1)
