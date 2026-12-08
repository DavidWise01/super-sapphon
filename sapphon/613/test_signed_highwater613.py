"""SAPPHON-613 — original signed highwater tests.

The witness and verifier are both controlled by local CI. The retained
predecessor is a caller-supplied fixture, not an independently held receipt.
"""
import copy
from contextlib import closing
import hashlib
import json
import shutil
import sqlite3
import tempfile
import unittest
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from signed_highwater613 import (Hold,Witness,GENESIS,check_receipt,
                                 check_successor,receipt_tip)

WID="witness613-local-01"
SOURCE=hashlib.sha256(b"pinned-original-github-source-evidence").hexdigest()
C1="challenge-613-000001"
C2="challenge-613-000002"
C3="challenge-613-000003"

class Highwater613Tests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name)
        self.db=self.root/"witness.sqlite"
        self.key=Ed25519PrivateKey.generate()
        self.public=self.key.public_key()
        self.w=Witness(self.db,self.key,WID)
        self.addCleanup(lambda:self.w.close() if self.w else None)

    def reopen(self,key=None,wid=WID):
        self.w.close()
        self.w=Witness(self.db,key or self.key,wid)

    def first(self):
        return self.w.admit(C1,SOURCE,None)

    def second(self,first=None):
        return self.w.admit(C2,SOURCE,first or self.w.latest())

    def test_01_genesis_original_signed_receipt(self):
        r=self.first()
        self.assertEqual(r["body"]["seq"],1)
        self.assertEqual(r["body"]["previous"],GENESIS)
        self.assertEqual(check_successor(r,None,self.public,WID),receipt_tip(r))

    def test_02_signed_ancestry_continuation(self):
        a=self.first();b=self.second(a)
        self.assertEqual(b["body"]["previous"],receipt_tip(a))
        self.assertEqual(check_successor(b,a,self.public,WID),receipt_tip(b))

    def test_03_restarted_local_journal_accepts_retained_tip(self):
        a=self.first();self.reopen()
        b=self.second(a)
        self.assertEqual(b["body"]["seq"],2)

    def test_04_consumed_challenge_replay_denied(self):
        a=self.first()
        with self.assertRaisesRegex(Hold,"already consumed"):
            self.w.admit(C1,SOURCE,a)

    def test_05_missing_highwater_after_first_denied(self):
        self.first()
        with self.assertRaisesRegex(Hold,"highwater required"):
            self.w.admit(C2,SOURCE,None)

    def test_06_forged_signature_denied(self):
        a=self.first();bad=copy.deepcopy(a)
        bad["signature"]="AA"*32
        with self.assertRaises(Hold):check_receipt(bad,self.public,WID)

    def test_07_substituted_signer_denied(self):
        a=self.first()
        other=Ed25519PrivateKey.generate().public_key()
        with self.assertRaises(Hold):check_receipt(a,other,WID)

    def test_08_unenrolled_witness_identifier_denied(self):
        a=self.first()
        with self.assertRaisesRegex(Hold,"enrollment"):
            check_receipt(a,self.public,"witness613-other-01")

    def test_09_changed_source_digest_denied(self):
        a=self.first();bad=copy.deepcopy(a)
        bad["body"]["source_sha256"]="0"*64
        with self.assertRaises(Hold):check_receipt(bad,self.public,WID)

    def test_10_changed_predecessor_denied(self):
        a=self.first();b=self.second(a)
        with self.assertRaises(Hold):check_successor(b,None,self.public,WID)

    def test_11_gap_ordinal_denied(self):
        a=self.first();b=self.second(a)
        with self.assertRaises(Hold):
            check_receipt(b,self.public,WID,receipt_tip(a),expected_seq=3)

    def test_12_same_identity_different_key_reenrollment_denied(self):
        self.w.close();self.w=None
        with self.assertRaisesRegex(Hold,"enrollment replaced"):
            Witness(self.db,Ed25519PrivateKey.generate(),WID)
        self.w=Witness(self.db,self.key,WID)

    def test_13_same_key_different_identity_reenrollment_denied(self):
        self.w.close();self.w=None
        with self.assertRaises(Hold):Witness(self.db,self.key,"witness613-other-01")
        self.w=Witness(self.db,self.key,WID)

    def test_14_sqlite_rollback_detected_from_retained_highwater(self):
        a=self.first()
        backup=self.root/"older.sqlite"
        with closing(sqlite3.connect(backup)) as dst:self.w.db.backup(dst)
        b=self.second(a)
        self.w.close();self.w=None
        shutil.copyfile(backup,self.db)
        for suffix in ("-wal","-shm"):
            sidecar=Path(str(self.db)+suffix)
            if sidecar.exists():sidecar.unlink()
        self.w=Witness(self.db,self.key,WID)
        with self.assertRaisesRegex(Hold,"rollback"):
            self.w.admit(C3,SOURCE,b)

    def test_15_backwards_highwater_rejected_across_session(self):
        a=self.first();self.second(a);self.reopen()
        with self.assertRaisesRegex(Hold,"rollback"):
            self.w.admit(C3,SOURCE,a)

    def test_16_missing_journal_after_retained_highwater_denied(self):
        a=self.first()
        self.w.close();self.w=None
        self.db.unlink()
        for suffix in ("-wal","-shm"):
            sidecar=Path(str(self.db)+suffix)
            if sidecar.exists():sidecar.unlink()
        self.w=Witness(self.db,self.key,WID)
        with self.assertRaisesRegex(Hold,"absent"):
            self.w.admit(C2,SOURCE,a)

    def test_17_identical_replay_still_one_use_after_restart(self):
        a=self.first();self.reopen()
        with self.assertRaisesRegex(Hold,"already consumed"):
            self.w.admit(C1,SOURCE,a)

    def test_18_invalid_source_sha_refused(self):
        with self.assertRaisesRegex(Hold,"hexadecimal"):
            self.w.admit(C1,"notsha",None)

    def test_19_invalid_challenge_refused(self):
        with self.assertRaisesRegex(Hold,"challenge"):
            self.w.admit("small",SOURCE,None)

    def test_20_transaction_rollback_after_invalid_attempt(self):
        a=self.first()
        with self.assertRaises(Hold):self.w.admit(C2,SOURCE,None)
        b=self.second(a)
        self.assertEqual(b["body"]["seq"],2)

    def test_21_external_key_pin_required_for_receipt(self):
        a=self.first();b=self.second(a)
        with self.assertRaises(Hold):
            check_successor(b,a,Ed25519PrivateKey.generate().public_key(),WID)

    def test_22_source_digest_identical_across_successors(self):
        a=self.first();b=self.second(a)
        self.assertEqual(a["body"]["source_sha256"],b["body"]["source_sha256"])
        self.assertNotEqual(receipt_tip(a),receipt_tip(b))

if __name__=="__main__":
    unittest.main(verbosity=2)
