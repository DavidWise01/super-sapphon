"""SAPPHON-626 — original signed response export, restart and rollback tests.

Reuses all 24 prior SAPPHON-625 adversarial tests, plus 20 new export tests.
Single CI operator supplies all keys and retained pins; external custody HOLD.
"""
import copy
import shutil
import sqlite3
from contextlib import closing
from pathlib import Path
from unittest.mock import patch
from test_custody_challenge625 import Challenge625Tests,WIT,Q1,Q2
from frozen_response626 import FrozenResponse626,response_path
from dual_highwater614 import H,Hold,raw
from custody_challenge625 import sign_request
from checkpoint619 import GENESIS

class Frozen626Tests(Challenge625Tests):
    def setUp(self):
        super().setUp()
        self.svc.close()
        self.out=self.root/"frozen-responses"
        self.out.mkdir()
        self.svc=FrozenResponse626(self.path,WIT,self.server,
                                    self.client.public_key(),self.high,self.out)

    def restart626(self):
        self.svc.close()
        self.svc=FrozenResponse626(self.path,WIT,self.server,
                                    self.client.public_key(),self.high,self.out)

    def deliver(self,nonce=Q1,prior=None,interrupt=None):
        prev=GENESIS if prior is None else H(raw(prior))
        sig=sign_request(self.client,nonce,1,self.tip1,prev)
        return self.svc.respond626(nonce,1,self.tip1,sig,prior,
                                    original_journal=self.service,interrupt=interrupt)

    def pending(self):
        def stop(stage):
            if stage=="after_commit_before_export":
                raise RuntimeError("injected post-commit stop")
        with self.assertRaisesRegex(RuntimeError,"post-commit"):
            self.deliver(interrupt=stop)
        return self.svc.latest()[2]

    def test_25_original_signed_bytes_final(self):
        r=self.deliver()
        self.assertEqual(r["status"],"NEW_EXACT")
        self.assertEqual(response_path(self.out,1).read_bytes(),raw(r["receipt"])+b"\n")

    def test_26_no_orphan_after_normal_finalization(self):
        self.deliver()
        self.assertFalse((self.out/("."+response_path(self.out,1).name+".stage")).exists())

    def test_27_interrupted_nonce_committed_without_export(self):
        ack=self.pending()
        self.assertEqual(self.svc.latest()[2],ack)
        self.assertFalse(response_path(self.out,1).exists())

    def test_28_restart_exact_original_reconciliation(self):
        ack=self.pending();data=raw(ack)+b"\n"
        self.restart626()
        r=self.svc.reconcile626(1,ack,expected_checkpoint=self.tip1)
        self.assertEqual(r["status"],"NEW_EXACT")
        self.assertEqual(response_path(self.out,1).read_bytes(),data)

    def test_29_no_resigning_in_recovery(self):
        ack=self.pending()
        class NoSigner:
            def sign(self,data):raise AssertionError("signing was attempted")
        self.svc.key=NoSigner()
        self.assertEqual(self.svc.reconcile626(1,ack)["status"],"NEW_EXACT")

    def test_30_readback_second_reconcile_idempotent(self):
        ack=self.pending()
        self.svc.reconcile626(1,ack)
        self.assertEqual(self.svc.reconcile626(1,ack)["status"],"EXISTING_EXACT")

    def test_31_missing_trusted_ack_denied(self):
        self.pending()
        with self.assertRaisesRegex(Hold,"current signed response pin required"):
            self.svc.reconcile626(1,None)

    def test_32_substituted_trusted_signature_denied(self):
        ack=self.pending();foreign=copy.deepcopy(ack)
        foreign["signature"]="AA=="
        with self.assertRaises(Hold):self.svc.reconcile626(1,foreign)

    def test_33_missing_original_sqlite_response_denied(self):
        ack=self.pending()
        self.svc.db.execute("DELETE FROM consumed")
        with self.assertRaisesRegex(Hold,"absent; no reconstruction"):
            self.svc.reconcile626(1,ack)

    def test_34_altered_original_signed_bytes_denied(self):
        ack=self.pending()
        self.svc.db.execute("UPDATE consumed SET receipt=?",(b"{}",))
        with self.assertRaisesRegex(Hold,"disagree"):
            self.svc.reconcile626(1,ack)

    def test_35_altered_digest_denied(self):
        ack=self.pending()
        self.svc.db.execute("UPDATE consumed SET digest=?",("f"*64,))
        with self.assertRaisesRegex(Hold,"disagree"):
            self.svc.reconcile626(1,ack)

    def test_36_conflicting_final_is_never_overwritten(self):
        ack=self.pending()
        p=response_path(self.out,1);p.write_bytes(b"hostile")
        with self.assertRaisesRegex(Hold,"conflicting original"):
            self.svc.reconcile626(1,ack)
        self.assertEqual(p.read_bytes(),b"hostile")

    def test_37_partial_exact_prefix_stage_restaged(self):
        ack=self.pending()
        stage=self.out/("."+response_path(self.out,1).name+".stage")
        stage.write_bytes((raw(ack)+b"\n")[:33])
        self.assertEqual(self.svc.reconcile626(1,ack)["status"],"NEW_EXACT")
        self.assertFalse(stage.exists())

    def test_38_divergent_staged_content_denied(self):
        ack=self.pending()
        stage=self.out/("."+response_path(self.out,1).name+".stage")
        stage.write_bytes(b"hostile-stage")
        with self.assertRaisesRegex(Hold,"divergent orphaned"):
            self.svc.reconcile626(1,ack)

    def test_39_symlinked_stage_denied(self):
        ack=self.pending()
        outside=self.root/"outside";outside.write_bytes(raw(ack)+b"\n")
        (self.out/("."+response_path(self.out,1).name+".stage")).symlink_to(outside)
        with self.assertRaisesRegex(Hold,"symlinked"):
            self.svc.reconcile626(1,ack)

    def test_40_symlinked_final_denied(self):
        ack=self.pending()
        outside=self.root/"outside";outside.write_bytes(raw(ack)+b"\n")
        response_path(self.out,1).symlink_to(outside)
        with self.assertRaisesRegex(Hold,"symlinked"):
            self.svc.reconcile626(1,ack)

    def test_41_interrupted_hardlink_recovers_full_stage(self):
        ack=self.pending()
        with patch("frozen_response626.os.link",side_effect=OSError("forced link fault")):
            with self.assertRaisesRegex(OSError,"forced link fault"):
                self.svc.reconcile626(1,ack)
        self.assertFalse(response_path(self.out,1).exists())
        self.assertEqual(self.svc.reconcile626(1,ack)["status"],"NEW_EXACT")

    def test_42_post_export_response_interruption(self):
        def stop(stage):
            if stage=="after_export_before_return":
                raise RuntimeError("injected post-export stop")
        with self.assertRaisesRegex(RuntimeError,"post-export"):
            self.deliver(interrupt=stop)
        ack=self.svc.latest()[2]
        self.restart626()
        self.assertEqual(self.svc.reconcile626(1,ack)["status"],"EXISTING_EXACT")

    def test_43_second_historical_response_exact(self):
        a=self.deliver()["receipt"]
        b=self.deliver(Q2,a)
        self.assertEqual(b["receipt"]["body"]["previous_response"],H(raw(a)))
        self.assertEqual(response_path(self.out,2).read_bytes(),raw(b["receipt"])+b"\n")
        self.restart626()
        self.assertEqual(self.svc.reconcile626(2,b,a,self.tip1)["status"],"EXISTING_EXACT")

    def test_44_older_valid_sqlite_snapshot_rejected(self):
        a=self.deliver()["receipt"]
        old=self.root/"old-export-journal.db"
        with closing(sqlite3.connect(old)) as copy_db:
            self.svc.db.backup(copy_db)
        b=self.deliver(Q2,a)["receipt"]
        self.svc.close()
        shutil.copyfile(old,self.path)
        for ext in ("-wal","-shm"):
            side=Path(str(self.path)+ext)
            if side.exists():side.unlink()
        self.svc=FrozenResponse626(self.path,WIT,self.server,
                                   self.client.public_key(),self.high,self.out)
        with self.assertRaisesRegex(Hold,"absent; no reconstruction"):
            self.svc.reconcile626(2,b,a,self.tip1)

# Only the extended class is loaded; its 24 inherited tests still execute.
def load_tests(loader,tests,pattern):
    return loader.loadTestsFromTestCase(Frozen626Tests)

if __name__=="__main__":
    import unittest
    unittest.main(verbosity=2)
