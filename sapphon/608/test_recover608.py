"""SAPPHON-608 native signed acquisition-journal recovery tests.

These use a real SQLite 607 journal and Ed25519-signed 607 receipts.
They do not substitute for real 598/605/606 custodial integration.
"""
import copy
import os
import sqlite3
import tempfile
import unittest
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from succession492 import ZERO, canonical, digest, certified, public
from acquisition607 import OriginalKeeperAcquisition607, PROTO as P607
from recover608 import (PROTO, recover_original608, verify_recovery608)
from succession492 import Hold

class Recovery608Tests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path=Path(self.tmp.name)/"original607.sqlite"
        self.verifier=Ed25519PrivateKey.generate()
        self.acquirer=Ed25519PrivateKey.generate()
        self.enrollment="9"*64
        self.original=certified(Ed25519PrivateKey.generate(),{"original":"598"})
        self.receipt605=certified(Ed25519PrivateKey.generate(),{"source":"605"})
        self.receipt606=certified(Ed25519PrivateKey.generate(),{"index":"606"})
        self.q=certified(self.verifier,dict(
            protocol=P607,operation="acquire",nonce="a"*64,
            source_598_tip=digest(self.original),
            source_605_tip=digest(self.receipt605),
            source_606_tip=digest(self.receipt606),
            previous_acquisition_tip=ZERO,enrollment_digest=self.enrollment))
        self.service=OriginalKeeperAcquisition607(
            self.path,self.acquirer,public(self.verifier),self.enrollment)
        raw=[canonical(x) for x in
             (self.original,self.receipt605,self.receipt606)]
        import hashlib
        body=dict(protocol=P607,ordinal=1,previous_acquisition_tip=ZERO,
            nonce=self.q["body"]["nonce"],query_hash=digest(self.q),
            source_tip=digest(self.original),
            source_605_tip=digest(self.receipt605),
            source_606_tip=digest(self.receipt606),
            exact_source_sha256=hashlib.sha256(raw[0]).hexdigest(),
            exact_605_sha256=hashlib.sha256(raw[1]).hexdigest(),
            exact_606_sha256=hashlib.sha256(raw[2]).hexdigest(),
            enrollment_digest=self.enrollment,acquisition_public=public(self.acquirer))
        self.original_receipt=certified(self.acquirer,body)
        self.tip=digest(self.original_receipt)
        with sqlite3.connect(self.path) as db:
            db.execute("INSERT INTO acquisition607 VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",(
                1,ZERO,self.tip,self.q["body"]["nonce"],digest(self.q),
                digest(self.original),digest(self.receipt605),digest(self.receipt606),
                *raw,canonical(self.original_receipt)))
        self.probe=self.make_probe("b"*64)

    def make_probe(self,nonce):
        return certified(self.verifier,dict(
            protocol=PROTO,operation="recover",nonce=nonce,
            original_query_hash=digest(self.q),
            expected_predecessor_acquisition_tip=ZERO,
            enrollment_digest=self.enrollment,
            acquisition_public=public(self.acquirer)))

    def recover(self,probe=None):
        return recover_original608(
            self.path,self.q,probe or self.probe,self.acquirer,
            public(self.verifier),self.enrollment,ZERO,batch_size=1)

    def verify_result(self,result,query=None,probe=None):
        return verify_recovery608(result,query or self.q,probe or self.probe,
            public(self.acquirer),public(self.verifier),self.enrollment,ZERO,
            digest(self.original),digest(self.receipt605),
            digest(self.receipt606))

    def test_608_01_exact_signed_original_receipt(self):
        result=self.recover()
        self.assertEqual(result["acquisition_receipt"],self.original_receipt)
        self.assertEqual(result["original_source"],self.original)
        self.assertEqual(self.verify_result(result),self.tip)

    def test_608_02_recovery_does_not_consume_second_nonce(self):
        self.recover()
        self.recover()
        with sqlite3.connect(self.path) as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM acquisition607").fetchone()[0],1)

    def test_608_03_distinct_probes_same_original(self):
        old=self.recover()
        other_probe=self.make_probe("c"*64)
        other=self.recover(other_probe)
        self.assertEqual(old["acquisition_receipt"],other["acquisition_receipt"])
        self.assertNotEqual(old["recovery_envelope"],other["recovery_envelope"])

    def test_608_04_probe_signature_forgery(self):
        forged=certified(Ed25519PrivateKey.generate(),self.probe["body"])
        with self.assertRaises(Hold):self.recover(forged)

    def test_608_05_wrong_original_query(self):
        q=certified(self.verifier,{**self.q["body"],"nonce":"f"*64})
        with self.assertRaises(Hold):
            recover_original608(self.path,q,self.probe,self.acquirer,
                public(self.verifier),self.enrollment,ZERO,batch_size=1)

    def test_608_06_wrong_retained_predecessor(self):
        with self.assertRaises(Hold):
            recover_original608(self.path,self.q,self.probe,self.acquirer,
                public(self.verifier),self.enrollment,"f"*64,batch_size=1)

    def test_608_07_removed_original_row(self):
        with sqlite3.connect(self.path) as db:
            db.execute("DELETE FROM acquisition607")
        with self.assertRaises(Hold):self.recover()

    def test_608_08_substituted_source_bytes(self):
        with sqlite3.connect(self.path) as db:
            db.execute("UPDATE acquisition607 SET exact_source=?",(b'{}',))
        with self.assertRaises(Hold):self.recover()

    def test_608_09_substituted_receipt(self):
        with sqlite3.connect(self.path) as db:
            db.execute("UPDATE acquisition607 SET receipt=?",(b'{}',))
        with self.assertRaises(Hold):self.recover()

    def test_608_10_substituted_recovery_envelope(self):
        result=self.recover()
        result["recovery_envelope"]=certified(
            Ed25519PrivateKey.generate(),result["recovery_envelope"]["body"])
        with self.assertRaises(Hold):self.verify_result(result)

    def test_608_11_recovery_after_restart(self):
        opened=OriginalKeeperAcquisition607(self.path,self.acquirer,
            public(self.verifier),self.enrollment,self.tip)
        self.assertEqual(opened.audit()["count"],1)
        self.assertEqual(self.recover()["acquisition_receipt"],self.original_receipt)

    def test_608_12_recovery_cannot_create_new_acquisition(self):
        before=self.path.stat().st_size
        self.recover()
        self.assertEqual(self.path.stat().st_size,before)

    def test_608_13_mismatched_source_highwater(self):
        result=self.recover()
        with self.assertRaises(Hold):
            verify_recovery608(result,self.q,self.probe,
                public(self.acquirer),public(self.verifier),self.enrollment,
                ZERO,"f"*64,digest(self.receipt605),digest(self.receipt606))

    def test_608_14_second_committed_successor_holds(self):
        q2=certified(self.verifier,{**self.q["body"],"nonce":"d"*64,
            "previous_acquisition_tip":self.tip})
        receipt2=certified(self.acquirer,{**self.original_receipt["body"],
            "ordinal":2,"previous_acquisition_tip":self.tip,
            "nonce":q2["body"]["nonce"],"query_hash":digest(q2)})
        with sqlite3.connect(self.path) as db:
            db.execute("INSERT INTO acquisition607 VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",(
                2,self.tip,digest(receipt2),q2["body"]["nonce"],digest(q2),
                digest(self.original),digest(self.receipt605),digest(self.receipt606),
                canonical(self.original),canonical(self.receipt605),
                canonical(self.receipt606),canonical(receipt2)))
        with self.assertRaises(Hold):self.recover()


if __name__=="__main__":
    tests=sorted(k for k in vars(Recovery608Tests) if k.startswith("test_608_"))
    result=unittest.TextTestRunner(verbosity=2).run(
        unittest.TestSuite(Recovery608Tests(k) for k in tests))
    raise SystemExit(0 if result.wasSuccessful() else 1)
