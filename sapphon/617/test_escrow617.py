"""SAPPHON-617: exact signed escrow, retry and cross-session faults.

All identities and directories belong to one CI operator. The repair source
is the signed receipt bytes escrowed at initial consumption, never a new key
signature or an inferred historical receipt.
"""
import copy
import hashlib
import json
import os
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from dual_highwater614 import DualWitnessJournal,enroll,H,raw
from custody_intake615 import Hold,export_path,read_export
from escrow617 import Custodian617

A="original-challenge-61701"
B="original-challenge-61702"
CA="custody-challenge-61701"
CB="custody-challenge-61702"
W1="witness-alpha-617"
W2="witness-bravo-617"
CID="custodian-local-617"
SRC=hashlib.sha256(b"pinned-source-boundary-617").hexdigest()

class Escrow617Tests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name)
        self.keys={W1:Ed25519PrivateKey.generate(),W2:Ed25519PrivateKey.generate()}
        self.public=enroll(self.keys)
        self.origin=DualWitnessJournal(self.root/"original.db",self.keys)
        self.addCleanup(self.origin.close)
        self.key=Ed25519PrivateKey.generate()
        self.folder=self.root/"exports";self.folder.mkdir()
        self.db=self.root/"custody.db"
        self.c=Custodian617(self.db,self.folder,CID,self.key,self.public)
        self.addCleanup(lambda:self.c.close() if self.c else None)
        self.a=self.origin.admit(A,SRC,None)

    def reopen(self):
        self.c.close()
        self.c=Custodian617(self.db,self.folder,CID,self.key,self.public)

    def interrupted(self,pair=None,prev=None,challenge=CA):
        def stop(stage):
            if stage=="after_commit_before_export":
                raise RuntimeError("injected-after-commit")
        with self.assertRaisesRegex(RuntimeError,"injected-after-commit"):
            self.c.admit617(pair or self.a,prev,challenge,interrupt=stop)

    def test_01_happy_path_exact_receipt_export(self):
        r=self.c.admit617(self.a,None,CA)
        self.assertEqual(r["status"],"NEW_EXACT")
        self.assertEqual(export_path(self.folder,CID,1).read_bytes(),
                         raw(r["receipt"])+b"\n")

    def test_02_original_escrow_commits_before_detached_export(self):
        self.interrupted()
        self.assertFalse(export_path(self.folder,CID,1).exists())
        row=self.c.db.execute("SELECT signed_receipt FROM escrow617").fetchone()
        self.assertIsNotNone(row)
        self.assertEqual(self.c.db.execute("SELECT count(*) FROM consumed").fetchone()[0],1)

    def test_03_exact_source_reconciliation_after_restart(self):
        self.interrupted()
        before=self.c.db.execute("SELECT signed_receipt FROM escrow617").fetchone()[0]
        self.reopen()
        r=self.c.reconcile617(1,self.a,None,CA)
        self.assertEqual(r["status"],"NEW_EXACT")
        self.assertEqual(before,export_path(self.folder,CID,1).read_bytes())

    def test_04_second_reconcile_is_read_only(self):
        self.interrupted()
        self.c.reconcile617(1,self.a,None,CA)
        r=self.c.reconcile617(1,self.a,None,CA)
        self.assertEqual(r["status"],"EXISTING_EXACT")

    def test_05_consumed_challenge_cannot_be_readmitted(self):
        self.interrupted()
        with self.assertRaisesRegex(Hold,"consumed"):
            self.c.admit617(self.a,None,CA)

    def test_06_changed_challenge_cannot_readmit_same_ordinal(self):
        self.interrupted()
        with self.assertRaisesRegex(Hold,"consumed"):
            self.c.admit617(self.a,None,CB)

    def test_07_wrong_recovery_challenge_denied(self):
        self.interrupted()
        with self.assertRaisesRegex(Hold,"challenge"):
            self.c.reconcile617(1,self.a,None,CB)

    def test_08_modified_escrow_bytes_denied(self):
        self.interrupted()
        self.c.db.execute("UPDATE escrow617 SET signed_receipt=?",(b"{}!",))
        with self.assertRaisesRegex(Hold,"substituted"):
            self.c.reconcile617(1,self.a,None,CA)

    def test_09_modified_escrow_digest_denied(self):
        self.interrupted()
        self.c.db.execute("UPDATE escrow617 SET receipt_sha256=?",("0"*64,))
        with self.assertRaisesRegex(Hold,"substituted"):
            self.c.reconcile617(1,self.a,None,CA)

    def test_10_missing_escrow_must_not_reconstruct(self):
        self.interrupted()
        self.c.db.execute("DELETE FROM escrow617")
        with self.assertRaisesRegex(Hold,"escrow missing"):
            self.c.reconcile617(1,self.a,None,CA)
        self.assertFalse(export_path(self.folder,CID,1).exists())

    def test_11_changed_consumed_receipt_digest_denied(self):
        self.interrupted()
        self.c.db.execute("UPDATE consumed SET receipt_sha=?",("f"*64,))
        with self.assertRaisesRegex(Hold,"consumption record"):
            self.c.reconcile617(1,self.a,None,CA)

    def test_12_altered_original_pair_denied(self):
        self.interrupted()
        changed=copy.deepcopy(self.a);changed["signatures"][W1]=""
        with self.assertRaises(Hold):
            self.c.reconcile617(1,changed,None,CA)

    def test_13_substituted_custodian_key_after_restart_denied(self):
        self.interrupted();self.c.close();self.c=None
        with self.assertRaisesRegex(Hold,"enrollment substitution"):
            Custodian617(self.db,self.folder,CID,Ed25519PrivateKey.generate(),self.public)
        self.c=Custodian617(self.db,self.folder,CID,self.key,self.public)

    def test_14_export_path_conflict_must_not_overwrite(self):
        self.interrupted()
        p=export_path(self.folder,CID,1);p.write_bytes(b"foreign")
        with self.assertRaisesRegex(Hold,"differs"):
            self.c.reconcile617(1,self.a,None,CA)
        self.assertEqual(p.read_bytes(),b"foreign")

    def test_15_symlinked_export_denied(self):
        self.interrupted()
        p=export_path(self.folder,CID,1)
        remote=self.root/"remote";remote.write_bytes(b"foreign")
        p.symlink_to(remote)
        with self.assertRaisesRegex(Hold,"symlinked"):
            self.c.reconcile617(1,self.a,None,CA)

    def test_16_export_interruption_retains_signed_escrow(self):
        import escrow617 as module
        real_open=module.os.open
        def fail(path,*args,**kw):
            if str(path).endswith(".json"):raise OSError("injected-write-failure")
            return real_open(path,*args,**kw)
        with patch.object(module.os,"open",side_effect=fail):
            with self.assertRaisesRegex(OSError,"injected-write-failure"):
                self.c.admit617(self.a,None,CA)
        self.assertEqual(self.c.db.execute("SELECT count(*) FROM escrow617").fetchone()[0],1)
        self.assertEqual(self.c.reconcile617(1,self.a,None,CA)["status"],"NEW_EXACT")

    def test_17_after_export_interruption_no_double_signing(self):
        def fail(stage):
            if stage=="after_export_before_return":raise RuntimeError("post-export")
        with self.assertRaisesRegex(RuntimeError,"post-export"):
            self.c.admit617(self.a,None,CA,interrupt=fail)
        old=export_path(self.folder,CID,1).read_bytes()
        self.reopen()
        self.assertEqual(self.c.reconcile617(1,self.a,None,CA)["status"],"EXISTING_EXACT")
        self.assertEqual(export_path(self.folder,CID,1).read_bytes(),old)

    def test_18_wrong_original_ordinal_denied(self):
        self.interrupted()
        with self.assertRaisesRegex(Hold,"escrow missing"):
            self.c.reconcile617(2,self.a,None,CA)

    def test_19_forged_original_predecessor_denied(self):
        self.interrupted()
        bad=copy.deepcopy(self.a);bad["body"]["seq"]=99
        with self.assertRaises(Hold):self.c.reconcile617(1,bad,None,CA)

    def test_20_cross_session_same_original_receipt(self):
        r=self.c.admit617(self.a,None,CA)
        self.reopen()
        again=self.c.reconcile617(1,self.a,None,CA)
        self.assertEqual(r["receipt"],again["receipt"])
        self.assertEqual(r["receipt_sha256"],again["receipt_sha256"])

    def test_21_missing_whole_escrow_database_denied(self):
        self.interrupted()
        self.c.close();self.c=None
        self.db.unlink()
        for ext in ("-wal","-shm"):
            p=Path(str(self.db)+ext)
            if p.exists():p.unlink()
        self.c=Custodian617(self.db,self.folder,CID,self.key,self.public)
        with self.assertRaisesRegex(Hold,"escrow missing"):
            self.c.reconcile617(1,self.a,None,CA)

    def test_22_later_historical_ordinal_exact_recovery(self):
        self.c.admit617(self.a,None,CA)
        second=self.origin.admit(B,SRC,self.a)
        self.interrupted(second,self.a,CB)
        self.reopen()
        r=self.c.reconcile617(2,second,self.a,CB)
        self.assertEqual(r["receipt"]["body"]["previous_tip"],
                         second["body"]["previous"])
        self.assertEqual(r["receipt"]["body"]["seq"],2)

    def test_23_failed_admission_leaves_no_consumption(self):
        broken=copy.deepcopy(self.a);broken["body"]["source_sha256"]="f"*64
        with self.assertRaises(Hold):self.c.admit617(broken,None,CA)
        self.assertEqual(self.c.db.execute("SELECT count(*) FROM consumed").fetchone()[0],0)
        self.assertEqual(self.c.db.execute("SELECT count(*) FROM escrow617").fetchone()[0],0)

    def test_24_frozen_record_ed25519_validation(self):
        self.interrupted()
        r=self.c.reconcile617(1,self.a,None,CA)
        got,_=read_export(self.folder,CID,1,self.key.public_key(),
                          self.a,None,self.public,CA)
        self.assertEqual(got,r["receipt"])

if __name__=="__main__":
    unittest.main(verbosity=2)
