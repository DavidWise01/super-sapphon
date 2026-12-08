"""SAPPHON-618: 22 crash, staging, inode, corruption and replay tests.

All signers, retained directory and journals are local GitHub CI fixtures.
No independent external custody or power-loss durability is asserted.
"""
import copy
import hashlib
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from dual_highwater614 import DualWitnessJournal,enroll,H,raw
from custody_intake615 import Hold,export_path,read_export
from finalize618 import Custodian618

W1="witness-alpha-618"
W2="witness-bravo-618"
CID="custodian-local-618"
A="original-challenge-61801"
B="original-challenge-61802"
C1="custody-challenge-61801"
C2="custody-challenge-61802"
SOURCE=hashlib.sha256(b"original-source-618").hexdigest()

class Finalize618Tests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name)
        self.keys={W1:Ed25519PrivateKey.generate(),W2:Ed25519PrivateKey.generate()}
        self.public=enroll(self.keys)
        self.origin=DualWitnessJournal(self.root/"original.db",self.keys)
        self.addCleanup(self.origin.close)
        self.key=Ed25519PrivateKey.generate()
        self.folder=self.root/"export";self.folder.mkdir()
        self.db=self.root/"custody.db"
        self.c=Custodian618(self.db,self.folder,CID,self.key,self.public)
        self.addCleanup(lambda:self.c.close() if self.c else None)
        self.a=self.origin.admit(A,SOURCE,None)

    def restart(self):
        self.c.close()
        self.c=Custodian618(self.db,self.folder,CID,self.key,self.public)

    def pending(self):
        def fail(stage):
            if stage=="after_commit_before_export":
                raise RuntimeError("interrupted-before-export")
        with self.assertRaisesRegex(RuntimeError,"interrupted-before-export"):
            self.c.admit618(self.a,None,C1,interrupt=fail)
        row=self.c.db.execute("SELECT signed_receipt FROM escrow617").fetchone()
        return row[0]

    def test_01_happy_path_exact_bytes(self):
        result=self.c.admit618(self.a,None,C1)
        self.assertEqual(result["status"],"NEW_EXACT")
        self.assertEqual(export_path(self.folder,CID,1).read_bytes(),raw(result["receipt"])+b"\n")

    def test_02_no_staged_file_after_success(self):
        self.c.admit618(self.a,None,C1)
        self.assertFalse(self.c.stage_path(1).exists())

    def test_03_pending_exact_recovery_after_restart(self):
        before=self.pending();self.restart()
        result=self.c.reconcile618(1,self.a,None,C1)
        self.assertEqual(result["status"],"NEW_EXACT")
        self.assertEqual(export_path(self.folder,CID,1).read_bytes(),before)

    def test_04_no_new_signature_during_reconcile(self):
        original=self.pending()
        class NoSign:
            def public_key(self):return self_key.public_key()
            def sign(self,data):raise RuntimeError("re-sign attempted")
        self_key=self.key
        self.c.key=NoSign()
        result=self.c.reconcile618(1,self.a,None,C1)
        self.assertEqual(export_path(self.folder,CID,1).read_bytes(),original)
        self.assertEqual(result["status"],"NEW_EXACT")

    def test_05_partial_stage_prefix_recovered(self):
        data=self.pending()
        self.c.stage_path(1).write_bytes(data[:25])
        self.restart()
        self.assertEqual(self.c.reconcile618(1,self.a,None,C1)["status"],"NEW_EXACT")
        self.assertEqual(export_path(self.folder,CID,1).read_bytes(),data)

    def test_06_full_stage_recovered(self):
        data=self.pending()
        self.c.stage_path(1).write_bytes(data)
        self.assertEqual(self.c.reconcile618(1,self.a,None,C1)["status"],"NEW_EXACT")
        self.assertEqual(export_path(self.folder,CID,1).read_bytes(),data)

    def test_07_divergent_stage_denied(self):
        self.pending();self.c.stage_path(1).write_bytes(b"hostile-stage")
        with self.assertRaisesRegex(Hold,"conflicting orphaned stage"):
            self.c.reconcile618(1,self.a,None,C1)
        self.assertFalse(export_path(self.folder,CID,1).exists())

    def test_08_symlink_stage_denied(self):
        data=self.pending();foreign=self.root/"foreign";foreign.write_bytes(data)
        self.c.stage_path(1).symlink_to(foreign)
        with self.assertRaisesRegex(Hold,"symlinked"):
            self.c.reconcile618(1,self.a,None,C1)

    def test_09_symlink_final_denied(self):
        data=self.pending();foreign=self.root/"foreign";foreign.write_bytes(data)
        export_path(self.folder,CID,1).symlink_to(foreign)
        with self.assertRaisesRegex(Hold,"symlinked"):
            self.c.reconcile618(1,self.a,None,C1)

    def test_10_conflicting_final_must_not_overwrite(self):
        self.pending()
        f=export_path(self.folder,CID,1);f.write_bytes(b"hostile-final")
        with self.assertRaisesRegex(Hold,"conflicting retained"):
            self.c.reconcile618(1,self.a,None,C1)
        self.assertEqual(f.read_bytes(),b"hostile-final")

    def test_11_exact_final_replay_read_only(self):
        result=self.c.admit618(self.a,None,C1)
        before=export_path(self.folder,CID,1).stat().st_ino
        self.assertEqual(self.c.reconcile618(1,self.a,None,C1)["status"],"EXISTING_EXACT")
        self.assertEqual(before,export_path(self.folder,CID,1).stat().st_ino)

    def test_12_post_commit_link_failure_preserves_escrow(self):
        data=self.pending()
        with patch("finalize618.os.link",side_effect=OSError("link failure")):
            with self.assertRaisesRegex(OSError,"link failure"):
                self.c.reconcile618(1,self.a,None,C1)
        self.assertFalse(export_path(self.folder,CID,1).exists())
        self.assertEqual(self.c.stage_path(1).read_bytes(),data)
        self.assertEqual(self.c.reconcile618(1,self.a,None,C1)["status"],"NEW_EXACT")

    def test_13_racing_final_creation_denied(self):
        self.pending()
        with patch("finalize618.os.link",side_effect=FileExistsError("racing")):
            with self.assertRaisesRegex(Hold,"racing"):
                self.c.reconcile618(1,self.a,None,C1)

    def test_14_after_export_before_return_restart(self):
        def fail(stage):
            if stage=="after_export_before_return":raise RuntimeError("post-export")
        with self.assertRaisesRegex(RuntimeError,"post-export"):
            self.c.admit618(self.a,None,C1,interrupt=fail)
        self.restart()
        self.assertEqual(self.c.reconcile618(1,self.a,None,C1)["status"],"EXISTING_EXACT")

    def test_15_existing_exact_final_with_orphan_stage_cleaned(self):
        result=self.c.admit618(self.a,None,C1)
        data=raw(result["receipt"])+b"\n"
        self.c.stage_path(1).write_bytes(data[:11])
        self.assertEqual(self.c.reconcile618(1,self.a,None,C1)["status"],"EXISTING_EXACT")
        self.assertFalse(self.c.stage_path(1).exists())

    def test_16_existing_exact_final_divergent_stage_hold(self):
        self.c.admit618(self.a,None,C1)
        self.c.stage_path(1).write_bytes(b"other")
        with self.assertRaisesRegex(Hold,"conflicting orphaned"):
            self.c.reconcile618(1,self.a,None,C1)

    def test_17_replayed_original_consumption_denied(self):
        self.pending()
        with self.assertRaisesRegex(Hold,"consumed"):
            self.c.admit618(self.a,None,C1)

    def test_18_wrong_challenge_for_reconciliation_denied(self):
        self.pending()
        with self.assertRaises(Hold):
            self.c.reconcile618(1,self.a,None,C2)

    def test_19_changed_original_signature_denied(self):
        self.pending()
        wrong=copy.deepcopy(self.a);wrong["signatures"][W1]=""
        with self.assertRaises(Hold):
            self.c.reconcile618(1,wrong,None,C1)

    def test_20_deleted_escrow_no_reconstruction(self):
        self.pending()
        self.c.db.execute("DELETE FROM escrow617")
        with self.assertRaisesRegex(Hold,"escrow missing"):
            self.c.reconcile618(1,self.a,None,C1)

    def test_21_second_historical_ordinal_exact(self):
        self.c.admit618(self.a,None,C1)
        b=self.origin.admit(B,SOURCE,self.a)
        def interrupt(stage):
            if stage=="after_commit_before_export":raise RuntimeError("pending")
        with self.assertRaisesRegex(RuntimeError,"pending"):
            self.c.admit618(b,self.a,C2,interrupt=interrupt)
        self.restart()
        r=self.c.reconcile618(2,b,self.a,C2)
        self.assertEqual(r["receipt"]["body"]["seq"],2)

    def test_22_original_export_ed25519_readback(self):
        r=self.c.admit618(self.a,None,C1)
        receipt,tip=read_export(self.folder,CID,1,self.key.public_key(),
                                self.a,None,self.public,C1)
        self.assertEqual(receipt,r["receipt"])

if __name__=="__main__":
    unittest.main(verbosity=2)
