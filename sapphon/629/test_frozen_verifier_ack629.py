"""SAPPHON-629: 84 inherited adversarial checks + 20 frozen export checks.

All independent pin fixtures, keys, source journals and export directories
remain controlled by the same CI operator: independent custody HOLD.
"""
import copy
import shutil
import sqlite3
from contextlib import closing
from pathlib import Path
from unittest.mock import patch
from test_verifier_challenge628 import Challenge628Tests,C1,C2,C3
from verifier_challenge628 import sign_request
from frozen_verifier_ack629 import FrozenVerifierAck629,ack_path629
from dual_highwater614 import Hold,H,raw
from checkpoint619 import GENESIS

class FrozenVerifier629Tests(Challenge628Tests):
    def setUp(self):
        super().setUp()
        self.export629=self.root/"frozen-verifier-acks";self.export629.mkdir()
        self.f629=FrozenVerifierAck629(self.verifier_db628,"retained-verifier-628",
                     self.verifier_key628,self.client_key628.public_key(),
                     self.signed627,self.export629)
        self.addCleanup(lambda:self.f629.close() if self.f629 is not None else None)

    def restart629(self):
        if self.f629 is not None:self.f629.close()
        self.f629=FrozenVerifierAck629(self.verifier_db628,"retained-verifier-628",
                     self.verifier_key628,self.client_key628.public_key(),
                     self.signed627,self.export629)

    def deliver629(self,nonce=C1,prior=None,interrupt=None):
        pin=self.current_627
        previous=GENESIS if prior is None else H(raw(prior))
        sig=sign_request(self.client_key628,nonce,1,pin,previous)
        return self.f629.respond629(nonce,1,pin,sig,prior,
                                    original_journal=self.svc,interrupt=interrupt)

    def pending629(self):
        self.ready()
        def stop(stage):
            if stage=="after_commit_before_export":
                raise RuntimeError("injected post-commit fault")
        with self.assertRaisesRegex(RuntimeError,"post-commit"):
            self.deliver629(interrupt=stop)
        return self.f629.latest()[2]

    def test_81_old_valid_sqlite_snapshot_denied(self):
        # The 628 test destructively replaces its SQLite file. Close this
        # phase's second connection first: open WAL handles invalidate the
        # restored snapshot and obscure the intended highwater assertion.
        self.f629.close();self.f629=None
        super().test_81_old_valid_sqlite_snapshot_denied()

    def test_82_deleted_sqlite_journal_denied_with_signed_prior(self):
        # Isolate the inherited deleted-DB adversarial fixture in the same way.
        self.f629.close();self.f629=None
        super().test_82_deleted_sqlite_journal_denied_with_signed_prior()

    def test_85_original_signed_ack_bytes_exact(self):
        self.ready();r=self.deliver629()
        self.assertEqual(r["status"],"NEW_EXACT")
        self.assertEqual(ack_path629(self.export629,1).read_bytes(),raw(r["receipt"])+b"\n")

    def test_86_new_export_cleans_stage(self):
        self.ready();self.deliver629()
        self.assertFalse((self.export629/("."+ack_path629(self.export629,1).name+".stage")).exists())

    def test_87_interruption_keeps_committed_nonce(self):
        ack=self.pending629()
        self.assertEqual(self.f629.latest()[2],ack)
        self.assertFalse(ack_path629(self.export629,1).exists())

    def test_88_restart_recovers_original_signed_ack(self):
        ack=self.pending629();self.restart629()
        self.assertEqual(self.f629.reconcile629(1,ack,expected_checkpoint=self.current_627)["status"],"NEW_EXACT")
        self.assertEqual(ack_path629(self.export629,1).read_bytes(),raw(ack)+b"\n")

    def test_89_reconciliation_never_resigns(self):
        ack=self.pending629()
        class NoSigner:
            def sign(self,data):raise AssertionError("re-sign forbidden")
        self.f629.key=NoSigner()
        self.assertEqual(self.f629.reconcile629(1,ack)["status"],"NEW_EXACT")

    def test_90_exact_replay_of_export_is_idempotent(self):
        ack=self.pending629()
        self.f629.reconcile629(1,ack)
        self.assertEqual(self.f629.reconcile629(1,ack)["status"],"EXISTING_EXACT")

    def test_91_missing_trusted_original_ack_denied(self):
        self.pending629()
        with self.assertRaisesRegex(Hold,"current signed response pin required"):
            self.f629.reconcile629(1,None)

    def test_92_forged_original_signature_denied(self):
        ack=self.pending629();bad=copy.deepcopy(ack);bad["signature"]="AA=="
        with self.assertRaises(Hold):self.f629.reconcile629(1,bad)

    def test_93_missing_original_committed_row_denied(self):
        ack=self.pending629()
        self.f629.db.execute("DELETE FROM consumed")
        with self.assertRaisesRegex(Hold,"absent; no reconstruction"):
            self.f629.reconcile629(1,ack)

    def test_94_changed_original_committed_bytes_denied(self):
        ack=self.pending629()
        self.f629.db.execute("UPDATE consumed SET receipt=?",(b"{}",))
        with self.assertRaisesRegex(Hold,"disagree"):
            self.f629.reconcile629(1,ack)

    def test_95_changed_original_digest_denied(self):
        ack=self.pending629()
        self.f629.db.execute("UPDATE consumed SET digest=?",("f"*64,))
        with self.assertRaisesRegex(Hold,"disagree"):
            self.f629.reconcile629(1,ack)

    def test_96_conflicting_final_file_denied_without_overwrite(self):
        ack=self.pending629();p=ack_path629(self.export629,1);p.write_bytes(b"hostile")
        with self.assertRaisesRegex(Hold,"conflicting"):
            self.f629.reconcile629(1,ack)
        self.assertEqual(p.read_bytes(),b"hostile")

    def test_97_partial_stage_recreated_from_original(self):
        ack=self.pending629()
        stage=self.export629/("."+ack_path629(self.export629,1).name+".stage")
        stage.write_bytes((raw(ack)+b"\n")[:29])
        self.assertEqual(self.f629.reconcile629(1,ack)["status"],"NEW_EXACT")

    def test_98_divergent_stage_denied(self):
        ack=self.pending629()
        stage=self.export629/("."+ack_path629(self.export629,1).name+".stage")
        stage.write_bytes(b"hostile-stage")
        with self.assertRaisesRegex(Hold,"divergent"):
            self.f629.reconcile629(1,ack)

    def test_99_symlinked_stage_denied(self):
        ack=self.pending629()
        target=self.root/"foreign629";target.write_bytes(raw(ack)+b"\n")
        (self.export629/("."+ack_path629(self.export629,1).name+".stage")).symlink_to(target)
        with self.assertRaisesRegex(Hold,"symlinked"):
            self.f629.reconcile629(1,ack)

    def test_100_symlinked_final_denied(self):
        ack=self.pending629();target=self.root/"foreign629";target.write_bytes(raw(ack)+b"\n")
        ack_path629(self.export629,1).symlink_to(target)
        with self.assertRaisesRegex(Hold,"symlinked"):
            self.f629.reconcile629(1,ack)

    def test_101_failed_hardlink_recoverable_without_resign(self):
        ack=self.pending629()
        with patch("frozen_verifier_ack629.os.link",side_effect=OSError("link interruption")):
            with self.assertRaisesRegex(OSError,"link interruption"):
                self.f629.reconcile629(1,ack)
        self.assertFalse(ack_path629(self.export629,1).exists())
        self.assertEqual(self.f629.reconcile629(1,ack)["status"],"NEW_EXACT")

    def test_102_interrupted_after_final_publish_readback(self):
        self.ready()
        def stop(stage):
            if stage=="after_export_before_return":raise RuntimeError("post-export")
        with self.assertRaisesRegex(RuntimeError,"post-export"):
            self.deliver629(interrupt=stop)
        ack=self.f629.latest()[2];self.restart629()
        self.assertEqual(self.f629.reconcile629(1,ack)["status"],"EXISTING_EXACT")

    def test_103_two_epoch_predecessor_continuity(self):
        self.ready()
        a=self.deliver629()["receipt"]
        b=self.deliver629(C2,a)["receipt"]
        self.assertEqual(b["body"]["previous_response"],H(raw(a)))
        self.assertEqual(ack_path629(self.export629,2).read_bytes(),raw(b)+b"\n")
        self.restart629()
        self.assertEqual(self.f629.reconcile629(2,b,a,self.current_627)["status"],"EXISTING_EXACT")

    def test_104_valid_old_sqlite_snapshot_cannot_reconcile_new_ack(self):
        self.ready();a=self.deliver629()["receipt"]
        old=self.root/"old-verifier629.db"
        with closing(sqlite3.connect(old)) as dst:self.f629.db.backup(dst)
        b=self.deliver629(C2,a)["receipt"]
        self.f629.close();self.f629=None
        # First close the other 628 connection so WAL contents cannot overrule snapshot.
        self.v628.close();self.v628=None
        shutil.copyfile(old,self.verifier_db628)
        for ext in ("-wal","-shm"):
            side=Path(str(self.verifier_db628)+ext)
            if side.exists():side.unlink()
        self.restart629()
        with self.assertRaisesRegex(Hold,"absent; no reconstruction"):
            self.f629.reconcile629(2,b,a,self.current_627)

def load_tests(loader,tests,pattern):
    return loader.loadTestsFromTestCase(FrozenVerifier629Tests)

if __name__=="__main__":
    import unittest
    unittest.main(verbosity=2)
