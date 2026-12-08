"""SAPPHON-614 two logical witness keys, locally retained highwater.

Tests neither establish separate operators nor independent durable custody.
"""
import base64
import copy
import hashlib
import shutil
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from dual_highwater614 import (DualWitnessJournal,Hold,GENESIS,
                              verify_pair,verify_pair_authentic,pair_tip,enroll,
                              raw,pub_bytes)

SRC=hashlib.sha256(b"SAPPHON-612Z pinned authenticated git readback").hexdigest()
W1="witness-alpha-614"
W2="witness-bravo-614"
C1="challenge-614-0001"
C2="challenge-614-0002"
C3="challenge-614-0003"

class Dual614Tests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name)
        self.path=self.root/"journal.db"
        self.keys={W1:Ed25519PrivateKey.generate(),W2:Ed25519PrivateKey.generate()}
        self.public=enroll(self.keys)
        self.j=DualWitnessJournal(self.path,self.keys)
        self.addCleanup(self.cleanup)

    def cleanup(self):
        if self.j is not None:
            self.j.close()
            self.j=None

    def reopen(self,keys=None):
        self.cleanup()
        self.j=DualWitnessJournal(self.path,keys or self.keys)

    def first(self):
        return self.j.admit(C1,SRC,None)

    def second(self,old=None):
        return self.j.admit(C2,SRC,old or self.j.latest())

    def test_01_two_distinct_signers_enrolled(self):
        self.assertNotEqual(pub_bytes(self.public[W1]),pub_bytes(self.public[W2]))

    def test_02_genesis_pair_verifies(self):
        a=self.first()
        self.assertEqual(a["body"]["seq"],1)
        self.assertEqual(a["body"]["previous"],GENESIS)
        self.assertEqual(verify_pair(a,self.public),pair_tip(a))

    def test_03_next_pair_binds_exact_previous_tip(self):
        a=self.first();b=self.second(a)
        self.assertEqual(b["body"]["previous"],pair_tip(a))
        self.assertEqual(verify_pair(b,self.public,a),pair_tip(b))

    def test_04_two_signatures_required(self):
        a=self.first()
        bad=copy.deepcopy(a);bad["signatures"].pop(W2)
        with self.assertRaises(Hold):verify_pair(bad,self.public)

    def test_05_replaced_alpha_signature_denied(self):
        a=self.first();bad=copy.deepcopy(a)
        bad["signatures"][W1]=base64.b64encode(b"0"*64).decode()
        with self.assertRaisesRegex(Hold,"signature"):verify_pair(bad,self.public)

    def test_06_replaced_bravo_signature_denied(self):
        a=self.first();bad=copy.deepcopy(a)
        bad["signatures"][W2]=base64.b64encode(b"1"*64).decode()
        with self.assertRaisesRegex(Hold,"signature"):verify_pair(bad,self.public)

    def test_07_mutated_source_digest_denied(self):
        a=self.first();bad=copy.deepcopy(a);bad["body"]["source_sha256"]="f"*64
        with self.assertRaisesRegex(Hold,"signature"):verify_pair(bad,self.public)

    def test_08_mutated_enrollment_denied(self):
        a=self.first();bad=copy.deepcopy(a);bad["body"]["enrollment"][W1]="0"*64
        with self.assertRaisesRegex(Hold,"enrollment"):verify_pair(bad,self.public)

    def test_09_one_witness_key_substitution_denied(self):
        a=self.first()
        altered={**self.public,W1:Ed25519PrivateKey.generate().public_key()}
        with self.assertRaises(Hold):verify_pair(a,altered)

    def test_10_duplicate_signer_key_enrollment_denied(self):
        with self.assertRaisesRegex(Hold,"distinct"):
            enroll({W1:self.keys[W1],W2:self.keys[W1]})

    def test_11_missing_signer_enrollment_denied(self):
        with self.assertRaisesRegex(Hold,"exactly two"):
            enroll({W1:self.keys[W1]})

    def test_12_changed_reenrollment_after_restart_denied(self):
        a=self.first();self.cleanup()
        altered={**self.keys,W2:Ed25519PrivateKey.generate()}
        with self.assertRaisesRegex(Hold,"enrollment changed"):
            DualWitnessJournal(self.path,altered)
        self.j=DualWitnessJournal(self.path,self.keys)
        self.assertEqual(pair_tip(self.j.latest()),pair_tip(a))

    def test_13_consumed_challenge_denied(self):
        a=self.first()
        with self.assertRaisesRegex(Hold,"already consumed"):
            self.j.admit(C1,SRC,a)

    def test_14_consumed_challenge_denied_after_reopen(self):
        a=self.first();self.reopen()
        with self.assertRaisesRegex(Hold,"already consumed"):
            self.j.admit(C1,SRC,a)

    def test_15_missing_pinned_highwater_denied(self):
        self.first()
        with self.assertRaisesRegex(Hold,"highwater required"):
            self.j.admit(C2,SRC,None)

    def test_16_stale_highwater_denied(self):
        a=self.first();self.second(a)
        with self.assertRaisesRegex(Hold,"rollback"):
            self.j.admit(C3,SRC,a)

    def test_17_restarted_journal_accepts_exact_retained_tip(self):
        a=self.first();self.reopen();b=self.second(a)
        self.assertEqual(b["body"]["seq"],2)

    def test_18_old_journal_restored_denied_by_retained_pair(self):
        a=self.first()
        old=self.root/"old.db"
        with closing(sqlite3.connect(old)) as connection:
            self.j.db.backup(connection)
        b=self.second(a)
        self.cleanup()
        shutil.copyfile(old,self.path)
        for suffix in ("-wal","-shm"):
            sidecar=Path(str(self.path)+suffix)
            if sidecar.exists():sidecar.unlink()
        self.j=DualWitnessJournal(self.path,self.keys)
        with self.assertRaisesRegex(Hold,"rollback"):
            self.j.admit(C3,SRC,b)

    def test_19_empty_journal_with_retained_tip_denied(self):
        a=self.first();self.cleanup()
        self.path.unlink()
        for suffix in ("-wal","-shm"):
            sidecar=Path(str(self.path)+suffix)
            if sidecar.exists():sidecar.unlink()
        self.j=DualWitnessJournal(self.path,self.keys)
        with self.assertRaisesRegex(Hold,"absent"):
            self.j.admit(C2,SRC,a)

    def test_20_forged_predecessor_denied(self):
        a=self.first();bad=copy.deepcopy(a);bad["signatures"][W1]=""
        with self.assertRaises(Hold):self.j.admit(C2,SRC,bad)

    def test_21_wrong_predecessor_ordinal_denied(self):
        a=self.first();b=self.second(a)
        with self.assertRaisesRegex(Hold,"ordinal"):
            verify_pair(b,self.public,None)

    def test_22_challenge_replay_with_source_change_denied(self):
        a=self.first()
        with self.assertRaisesRegex(Hold,"already consumed"):
            self.j.admit(C1,"f"*64,a)

    def test_23_invalid_challenge_denied(self):
        with self.assertRaisesRegex(Hold,"challenge"):
            self.j.admit("tiny",SRC,None)

    def test_24_invalid_source_hash_denied(self):
        with self.assertRaisesRegex(Hold,"commitment"):
            self.j.admit(C1,"not-hash",None)

    def test_25_incomplete_signature_rolls_back_transaction(self):
        original=self.keys[W2]
        class BrokenSigner:
            def public_key(self):return original.public_key()
            def sign(self,value):raise RuntimeError("simulated signer unavailable")
        self.j.keys[W2]=BrokenSigner()
        with self.assertRaisesRegex(RuntimeError,"unavailable"):
            self.j.admit(C1,SRC,None)
        self.assertIsNone(self.j.latest())
        self.j.keys[W2]=original
        self.assertEqual(self.first()["body"]["seq"],1)

    def test_26_no_surviving_partial_receipt(self):
        self.test_25_incomplete_signature_rolls_back_transaction()
        row=self.j.db.execute("SELECT count(*) FROM receipts").fetchone()
        self.assertEqual(row[0],1)

    def test_27_bundle_exact_readback(self):
        a=self.first();b=self.second(a);self.reopen()
        self.assertEqual(pair_tip(self.j.latest()),pair_tip(b))

    def test_28_missing_historical_predecessor_denied(self):
        a=self.first();b=self.second(a)
        with self.assertRaisesRegex(Hold,"rollback"):
            verify_pair(b,self.public,dict(body={**a["body"],"seq":99},
                                          signatures=a["signatures"]))

    def test_29_different_witness_id_denied(self):
        a=self.first()
        altered={**self.public,"witness-foreign-614":self.public[W1]}
        with self.assertRaises(Hold):verify_pair(a,altered)

    def test_30_same_original_source_binding_across_epoch(self):
        a=self.first();b=self.second(a)
        self.assertEqual(a["body"]["source_sha256"],b["body"]["source_sha256"])
        self.assertNotEqual(pair_tip(a),pair_tip(b))

if __name__=="__main__":
    unittest.main(verbosity=2)
