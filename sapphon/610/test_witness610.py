"""SAPPHON-610: signed checkpoint witness replay and rollback qualification.

All cryptographic records are synthetic fixture inputs using real Ed25519
signatures. Separately administered external operations remain unverified.
"""
import json
import os
import sqlite3
import tempfile
import unittest
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from succession492 import ZERO, Hold, certified, digest, public
from retention609 import PROTO as P609
from witness610 import (PROTO, CheckpointWitness610,verify_readback610)

class Witness610Tests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.path=Path(self.tmp.name)/"external-witness610.sqlite"
        self.custodian=Ed25519PrivateKey.generate()
        self.acquisition=Ed25519PrivateKey.generate()
        self.verifier=Ed25519PrivateKey.generate()
        self.witness=Ed25519PrivateKey.generate()
        self.enrollment="1"*64
        self.original="2"*64
        self.service=CheckpointWitness610(
            self.path,self.witness,public(self.custodian),
            public(self.acquisition),public(self.verifier),
            self.enrollment,batch_size=1)
        self.c1=self.checkpoint(ZERO,self.original,1)
        self.q1=self.query(self.c1,ZERO,ZERO,"a"*64)

    def checkpoint(self,prior,original,ordinal):
        return certified(self.custodian,dict(
            protocol=P609,ordinal=ordinal,previous_custody_tip=prior,
            original_predecessor_tip=ZERO if ordinal==1 else self.original,
            original_acquisition_tip=original,
            original_nonce=("3" if ordinal==1 else "4")*64,
            recovery_probe_nonce=("5" if ordinal==1 else "6")*64,
            original_query_hash="7"*64,recovery_probe_hash="8"*64,
            exact_original_receipt_sha256="9"*64,
            exact_recovery_envelope_sha256="a"*64,
            retained_evidence_sha256="b"*64,
            source_598_tip="c"*64,source_605_tip="d"*64,source_606_tip="e"*64,
            enrollment_digest=self.enrollment,
            custodian_public=public(self.custodian)))

    def query(self,c,previous_witness,previous_custody,nonce):
        return certified(self.verifier,dict(
            protocol=PROTO,operation="checkpoint_readback",nonce=nonce,
            expected_witness_tip=previous_witness,
            expected_custody_predecessor=previous_custody,
            expected_original_acquisition_tip=c["body"]["original_acquisition_tip"],
            checkpoint_sha256=digest(c),enrollment_digest=self.enrollment))

    def verify(self,result,query,prior_witness,prior_custody,original):
        return verify_readback610(result,query,public(self.witness),
            public(self.verifier),public(self.custodian),
            public(self.acquisition),self.enrollment,
            prior_witness,prior_custody,original)

    def accept_one(self):
        return self.service.readback(self.q1,self.c1,ZERO)

    def test_610_01_signed_original_checkpoint(self):
        result=self.accept_one()
        self.assertEqual(self.verify(result,self.q1,ZERO,ZERO,self.original),result["witness_tip"])

    def test_610_02_two_successors_and_restart(self):
        first=self.accept_one()
        c2=self.checkpoint(digest(self.c1),self.original,2)
        q2=self.query(c2,first["witness_tip"],digest(self.c1),"b"*64)
        second=self.service.readback(q2,c2,first["witness_tip"])
        restarted=CheckpointWitness610(self.path,self.witness,
            public(self.custodian),public(self.acquisition),
            public(self.verifier),self.enrollment,second["witness_tip"],batch_size=1)
        self.assertEqual(restarted.audit()["count"],2)
        self.assertEqual(restarted.audit()["custody_tip"],digest(c2))

    def test_610_03_stale_retained_witness_tip(self):
        self.accept_one()
        with self.assertRaises(Hold):
            CheckpointWitness610(self.path,self.witness,public(self.custodian),
                public(self.acquisition),public(self.verifier),self.enrollment,ZERO)

    def test_610_04_missing_historical_checkpoint(self):
        r=self.accept_one()
        with sqlite3.connect(self.path) as db:db.execute("DELETE FROM witness610")
        with self.assertRaises(Hold):
            CheckpointWitness610(self.path,self.witness,public(self.custodian),
                public(self.acquisition),public(self.verifier),
                self.enrollment,r["witness_tip"])

    def test_610_05_mutated_checkpoint_bytes(self):
        self.accept_one()
        with sqlite3.connect(self.path) as db:
            db.execute("UPDATE witness610 SET checkpoint=?",(b'{}',))
        with self.assertRaises(Hold):self.service.audit()

    def test_610_06_forged_custodian_signature(self):
        bad=certified(Ed25519PrivateKey.generate(),self.c1["body"])
        q=self.query(bad,ZERO,ZERO,"a"*64)
        with self.assertRaises(Hold):self.service.readback(q,bad,ZERO)

    def test_610_07_forged_verifier_challenge(self):
        bad=certified(Ed25519PrivateKey.generate(),self.q1["body"])
        with self.assertRaises(Hold):self.service.readback(bad,self.c1,ZERO)

    def test_610_08_duplicate_query_nonce(self):
        first=self.accept_one()
        c2=self.checkpoint(digest(self.c1),self.original,2)
        q2=self.query(c2,first["witness_tip"],digest(self.c1),"a"*64)
        with self.assertRaises(Hold):self.service.readback(q2,c2,first["witness_tip"])

    def test_610_09_wrong_custody_predecessor(self):
        first=self.accept_one()
        c2=self.checkpoint("f"*64,self.original,2)
        q2=self.query(c2,first["witness_tip"],"f"*64,"b"*64)
        with self.assertRaises(Hold):self.service.readback(q2,c2,first["witness_tip"])

    def test_610_10_wrong_original_highwater(self):
        q=self.query(self.c1,ZERO,ZERO,"a"*64)
        with self.assertRaises(Hold):
            self.verify(dict(response=certified(self.witness,{}),
                checkpoint=self.c1,witness_tip=ZERO),
                q,ZERO,ZERO,"f"*64)

    def test_610_11_distinct_signer_enrollment(self):
        with self.assertRaises(Hold):
            CheckpointWitness610(self.path,self.acquisition,
                public(self.custodian),public(self.acquisition),
                public(self.verifier),self.enrollment)

    def test_610_12_precommit_exception_rolls_back(self):
        self.service.interrupt=lambda _:(_ for _ in ()).throw(RuntimeError("cut"))
        with self.assertRaises(RuntimeError):self.accept_one()
        self.assertEqual(self.service.audit()["count"],0)

    def test_610_13_posix_exit_before_commit(self):
        if not hasattr(os,"fork"):self.skipTest("POSIX fork required")
        pid=os.fork()
        if pid==0:
            self.service.interrupt=lambda _:os._exit(77)
            try:self.accept_one()
            except BaseException:os._exit(99)
            os._exit(98)
        _,status=os.waitpid(pid,0)
        self.assertTrue(os.WIFEXITED(status))
        self.assertEqual(os.WEXITSTATUS(status),77)
        self.assertEqual(self.service.audit()["count"],0)

    def test_610_14_substituted_response_signature(self):
        r=self.accept_one()
        r["response"]=certified(Ed25519PrivateKey.generate(),r["response"]["body"])
        with self.assertRaises(Hold):
            self.verify(r,self.q1,ZERO,ZERO,self.original)

if __name__=="__main__":
    cases=sorted(n for n in vars(Witness610Tests) if n.startswith("test_610_"))
    result=unittest.TextTestRunner(verbosity=2).run(
        unittest.TestSuite(Witness610Tests(n) for n in cases))
    raise SystemExit(0 if result.wasSuccessful() else 1)
