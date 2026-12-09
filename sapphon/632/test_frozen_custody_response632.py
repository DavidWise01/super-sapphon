"""SAPPHON-632: 140 inherited adversarial checks + 20 frozen exact-response export checks.

All independent pin fixtures, keys, source journals and export directories
remain controlled by the same CI operator: independent custody HOLD.
"""
import copy
import shutil
import sqlite3
from contextlib import closing
from pathlib import Path
from unittest.mock import patch
from test_custody_challenge631 import Custody631Tests,Q1,Q2,Q3
from custody_challenge631 import sign_request
from frozen_custody_response632 import FrozenCustodyResponse632,response_path632
from dual_highwater614 import Hold,H,raw
from checkpoint619 import GENESIS

class FrozenCustody632Tests(Custody631Tests):
    def setUp(self):
        super().setUp()
        self.export632=self.root/"frozen-custody-responses";self.export632.mkdir()
        self.f632=FrozenCustodyResponse632(self.db631,"verifier-custody-631",
                     self.server631,self.client631.public_key(),
                     self.signed630,self.export632)
        self.addCleanup(lambda:self.f632.close() if self.f632 is not None else None)

    def restart632(self):
        if self.f632 is not None:self.f632.close()
        self.f632=FrozenCustodyResponse632(self.db631,"verifier-custody-631",
                     self.server631,self.client631.public_key(),
                     self.signed630,self.export632)

    def deliver632(self,nonce=Q1,prior=None,interrupt=None):
        pin=self.current630
        previous=GENESIS if prior is None else H(raw(prior))
        sig=sign_request(self.client631,nonce,1,pin,previous)
        return self.f632.respond632(nonce,1,pin,sig,prior,
                                    original_journal=self.svc,interrupt=interrupt)

    def pending632(self):
        self.ready631()
        def stop(stage):
            if stage=="after_commit_before_export":
                raise RuntimeError("injected post-commit fault")
        with self.assertRaisesRegex(RuntimeError,"post-commit"):
            self.deliver632(interrupt=stop)
        return self.f632.latest()[2]

    def test_137_old_valid_sqlite_snapshot_denied(self):
        # The 628 test destructively replaces its SQLite file. Close this
        # phase's second connection first: open WAL handles invalidate the
        # restored snapshot and obscure the intended highwater assertion.
        self.f632.close();self.f632=None
        super().test_81_old_valid_sqlite_snapshot_denied()

    def test_138_deleted_sqlite_journal_denied_with_signed_prior(self):
        # Isolate the inherited deleted-DB adversarial fixture in the same way.
        self.f632.close();self.f632=None
        super().test_82_deleted_sqlite_journal_denied_with_signed_prior()

    def test_137_older_valid_631_db_snapshot_denied(self):
        # This inherited test replaces the SAPPHON-631 SQLite DB.
        # The SAPPHON-632 extra connection must be closed beforehand.
        self.f632.close();self.f632=None
        super().test_137_older_valid_631_db_snapshot_denied()

    def test_141_original_signed_ack_bytes_exact(self):
        self.ready631();r=self.deliver632()
        self.assertEqual(r["status"],"NEW_EXACT")
        self.assertEqual(response_path632(self.export632,1).read_bytes(),raw(r["receipt"])+b"\n")

    def test_142_new_export_cleans_stage(self):
        self.ready631();self.deliver632()
        self.assertFalse((self.export632/("."+response_path632(self.export632,1).name+".stage")).exists())

    def test_143_interruption_keeps_committed_nonce(self):
        ack=self.pending632()
        self.assertEqual(self.f632.latest()[2],ack)
        self.assertFalse(response_path632(self.export632,1).exists())

    def test_144_restart_recovers_original_signed_ack(self):
        ack=self.pending632();self.restart632()
        self.assertEqual(self.f632.reconcile632(1,ack,expected_checkpoint=self.current630)["status"],"NEW_EXACT")
        self.assertEqual(response_path632(self.export632,1).read_bytes(),raw(ack)+b"\n")

    def test_145_reconciliation_never_resigns(self):
        ack=self.pending632()
        class NoSigner:
            def sign(self,data):raise AssertionError("re-sign forbidden")
        self.f632.key=NoSigner()
        self.assertEqual(self.f632.reconcile632(1,ack)["status"],"NEW_EXACT")

    def test_146_exact_replay_of_export_is_idempotent(self):
        ack=self.pending632()
        self.f632.reconcile632(1,ack)
        self.assertEqual(self.f632.reconcile632(1,ack)["status"],"EXISTING_EXACT")

    def test_147_missing_trusted_original_ack_denied(self):
        self.pending632()
        with self.assertRaisesRegex(Hold,"current signed response pin required"):
            self.f632.reconcile632(1,None)

    def test_148_forged_original_signature_denied(self):
        ack=self.pending632();bad=copy.deepcopy(ack);bad["signature"]="AA=="
        with self.assertRaises(Hold):self.f632.reconcile632(1,bad)

    def test_149_missing_original_committed_row_denied(self):
        ack=self.pending632()
        self.f632.db.execute("DELETE FROM consumed")
        with self.assertRaisesRegex(Hold,"absent; no reconstruction"):
            self.f632.reconcile632(1,ack)

    def test_150_changed_original_committed_bytes_denied(self):
        ack=self.pending632()
        self.f632.db.execute("UPDATE consumed SET receipt=?",(b"{}",))
        with self.assertRaisesRegex(Hold,"disagree"):
            self.f632.reconcile632(1,ack)

    def test_151_changed_original_digest_denied(self):
        ack=self.pending632()
        self.f632.db.execute("UPDATE consumed SET digest=?",("f"*64,))
        with self.assertRaisesRegex(Hold,"disagree"):
            self.f632.reconcile632(1,ack)

    def test_152_conflicting_final_file_denied_without_overwrite(self):
        ack=self.pending632();p=response_path632(self.export632,1);p.write_bytes(b"hostile")
        with self.assertRaisesRegex(Hold,"conflicting"):
            self.f632.reconcile632(1,ack)
        self.assertEqual(p.read_bytes(),b"hostile")

    def test_153_partial_stage_recreated_from_original(self):
        ack=self.pending632()
        stage=self.export632/("."+response_path632(self.export632,1).name+".stage")
        stage.write_bytes((raw(ack)+b"\n")[:29])
        self.assertEqual(self.f632.reconcile632(1,ack)["status"],"NEW_EXACT")

    def test_154_divergent_stage_denied(self):
        ack=self.pending632()
        stage=self.export632/("."+response_path632(self.export632,1).name+".stage")
        stage.write_bytes(b"hostile-stage")
        with self.assertRaisesRegex(Hold,"divergent"):
            self.f632.reconcile632(1,ack)

    def test_155_symlinked_stage_denied(self):
        ack=self.pending632()
        target=self.root/"foreign629";target.write_bytes(raw(ack)+b"\n")
        (self.export632/("."+response_path632(self.export632,1).name+".stage")).symlink_to(target)
        with self.assertRaisesRegex(Hold,"symlinked"):
            self.f632.reconcile632(1,ack)

    def test_156_symlinked_final_denied(self):
        ack=self.pending632();target=self.root/"foreign629";target.write_bytes(raw(ack)+b"\n")
        response_path632(self.export632,1).symlink_to(target)
        with self.assertRaisesRegex(Hold,"symlinked"):
            self.f632.reconcile632(1,ack)

    def test_157_failed_hardlink_recoverable_without_resign(self):
        ack=self.pending632()
        with patch("frozen_custody_response632.os.link",side_effect=OSError("link interruption")):
            with self.assertRaisesRegex(OSError,"link interruption"):
                self.f632.reconcile632(1,ack)
        self.assertFalse(response_path632(self.export632,1).exists())
        self.assertEqual(self.f632.reconcile632(1,ack)["status"],"NEW_EXACT")

    def test_158_interrupted_after_final_publish_readback(self):
        self.ready631()
        def stop(stage):
            if stage=="after_export_before_return":raise RuntimeError("post-export")
        with self.assertRaisesRegex(RuntimeError,"post-export"):
            self.deliver632(interrupt=stop)
        ack=self.f632.latest()[2];self.restart632()
        self.assertEqual(self.f632.reconcile632(1,ack)["status"],"EXISTING_EXACT")

    def test_159_two_epoch_predecessor_continuity(self):
        self.ready631()
        a=self.deliver632()["receipt"]
        b=self.deliver632(Q2,a)["receipt"]
        self.assertEqual(b["body"]["previous_response"],H(raw(a)))
        self.assertEqual(response_path632(self.export632,2).read_bytes(),raw(b)+b"\n")
        self.restart632()
        self.assertEqual(self.f632.reconcile632(2,b,a,self.current630)["status"],"EXISTING_EXACT")

    def test_160_valid_old_sqlite_snapshot_cannot_reconcile_new_ack(self):
        self.ready631();a=self.deliver632()["receipt"]
        old=self.root/"old-verifier629.db"
        with closing(sqlite3.connect(old)) as dst:self.f632.db.backup(dst)
        b=self.deliver632(Q2,a)["receipt"]
        self.f632.close();self.f632=None
        self.service631.close();self.service631=None
        shutil.copyfile(old,self.db631)
        for ext in ("-wal","-shm"):
            side=Path(str(self.db631)+ext)
            if side.exists():side.unlink()
        self.restart632()
        with self.assertRaisesRegex(Hold,"absent; no reconstruction"):
            self.f632.reconcile632(2,b,a,self.current630)

def load_tests(loader,tests,pattern):
    return loader.loadTestsFromTestCase(FrozenCustody632Tests)

if __name__=="__main__":
    import unittest
    unittest.main(verbosity=2)
