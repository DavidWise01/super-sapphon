"""SAPPHON-623 adversarial recovery acknowledgment export qualification.

Locally provisioned CI keys and paths are NOT independent external custody.
"""
import copy
import hashlib
import sqlite3
import shutil
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import patch
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from dual_highwater614 import DualWitnessJournal,enroll,H,raw
from custody_intake615 import Hold,export_path
from finalize618 import Custodian618
from checkpoint619 import PublicationCheckpoint619
from verifier_highwater620 import VerifierHighwater620
from frozen_highwater621 import FrozenHighwater621
from recovery_consumption622 import signed_request,GENESIS
from frozen_ack623 import FrozenAcknowledgment623,ack_path

W1="witness-alpha-623";W2="witness-bravo-623"
PUB="publication-witness-623";CID="custodian-local-623";SID="sealed-verifier-623"
SRC=hashlib.sha256(b"original-source-623").hexdigest()
O="original-challenge-62301";C="custody-challenge-62301"
N1="recovery-challenge-62301";N2="recovery-challenge-62302";N3="recovery-challenge-62303"

class FrozenAck623Tests(unittest.TestCase):
    def setUp(self):
        t=tempfile.TemporaryDirectory();self.addCleanup(t.cleanup)
        self.root=Path(t.name)
        keys={W1:Ed25519PrivateKey.generate(),W2:Ed25519PrivateKey.generate()}
        pubs=enroll(keys)
        origin=DualWitnessJournal(self.root/"origin.db",keys);self.addCleanup(origin.close)
        pair=origin.admit(O,SRC,None)
        ck=Ed25519PrivateKey.generate()
        exports=self.root/"exports";exports.mkdir()
        cust=Custodian618(self.root/"cust.db",exports,CID,ck,pubs);self.addCleanup(cust.close)
        cust.admit618(pair,None,C)
        pubkey=Ed25519PrivateKey.generate()
        pubdir=self.root/"published";pubdir.mkdir()
        pub=PublicationCheckpoint619(pubdir,PUB,pubkey,CID,exports,ck.public_key(),pubs)
        _,ptip=pub.issue(pair,None,C)
        self.ver=VerifierHighwater620(self.root/"verifier.db",PUB,pubkey.public_key())
        self.addCleanup(self.ver.close)
        self.ver.admit(pubdir,pair,export_path(exports,CID,1).read_bytes(),None)
        sealkey=Ed25519PrivateKey.generate()
        seal_dir=self.root/"seals";seal_dir.mkdir()
        self.frozen=FrozenHighwater621(seal_dir,SID,sealkey)
        self.seal=self.frozen.issue(self.ver)["tip"]
        self.ptip=ptip;self.seal_dir=seal_dir
        self.server=Ed25519PrivateKey.generate()
        self.client=Ed25519PrivateKey.generate()
        self.db=self.root/"recover.db"
        self.out=self.root/"retained";self.out.mkdir()
        self.service=FrozenAcknowledgment623(self.db,self.server,self.client.public_key(),
                                              SID,sealkey.public_key(),self.out)
        self.addCleanup(lambda:self.service.close() if self.service else None)

    def reopen(self):
        self.service.close()
        self.service=FrozenAcknowledgment623(self.db,self.server,self.client.public_key(),
                                SID,self.frozen.public,self.out)

    def consume(self,nonce=N1,prior=None,interrupt=None):
        sig=signed_request(self.client,nonce,self.seal,
                           GENESIS if prior is None else H(raw(prior)))
        return self.service.consume623(self.ver,self.frozen,self.seal_dir,1,
                                       self.ptip,self.seal,nonce,sig,prior,interrupt)

    def pending(self):
        def stop(stage):
            if stage=="after_commit_before_export":raise RuntimeError("interrupted")
        with self.assertRaisesRegex(RuntimeError,"interrupted"):
            self.consume(interrupt=stop)
        return self.service.latest()[2]

    def test_01_complete_export_exact_bytes(self):
        a=self.consume()
        self.assertEqual(ack_path(self.out,1).read_bytes(),raw(a["receipt"])+b"\n")

    def test_02_complete_export_sha_identity(self):
        a=self.consume()
        self.assertEqual(H(ack_path(self.out,1).read_bytes()[:-1]),a["tip"])

    def test_03_pending_escrow_and_consumption(self):
        a=self.pending()
        self.assertFalse(ack_path(self.out,1).exists())
        self.assertEqual(self.service.latest()[2],a)

    def test_04_restart_reconciles_without_resign(self):
        a=self.pending();self.reopen()
        class DontSign:
            def public_key(s):return self.server.public_key()
            def sign(s,data):raise RuntimeError("resigning forbidden")
        self.service.key=DontSign()
        self.assertEqual(self.service.reconcile623(1,a,None,self.seal)["status"],"NEW_EXACT")
        self.assertEqual(ack_path(self.out,1).read_bytes(),raw(a)+b"\n")

    def test_05_second_reconciliation_idempotent(self):
        a=self.pending()
        self.service.reconcile623(1,a,None,self.seal)
        self.assertEqual(self.service.reconcile623(1,a,None,self.seal)["status"],"EXISTING_EXACT")

    def test_06_missing_trusted_ack_denied(self):
        self.pending()
        with self.assertRaisesRegex(Hold,"trusted current"):
            self.service.reconcile623(1,None)

    def test_07_substituted_trusted_ack_denied(self):
        a=self.pending();bad=copy.deepcopy(a);bad["signature"]="AA=="
        with self.assertRaises(Hold):self.service.reconcile623(1,bad)

    def test_08_conflicting_existing_export_denied(self):
        a=self.pending();p=ack_path(self.out,1);p.write_bytes(b"forged")
        with self.assertRaisesRegex(Hold,"conflicting frozen"):
            self.service.reconcile623(1,a)
        self.assertEqual(p.read_bytes(),b"forged")

    def test_09_missing_local_escrow_denied(self):
        a=self.pending()
        self.service.db.execute("DELETE FROM consumed")
        with self.assertRaisesRegex(Hold,"missing; no reconstruction"):
            self.service.reconcile623(1,a)

    def test_10_changed_signed_bytes_denied(self):
        a=self.pending();self.service.db.execute("UPDATE consumed SET acknowledgment=?",(b"{}",))
        with self.assertRaisesRegex(Hold,"disagrees"):
            self.service.reconcile623(1,a)

    def test_11_changed_digest_denied(self):
        a=self.pending();self.service.db.execute("UPDATE consumed SET ack_sha=?",("a"*64,))
        with self.assertRaisesRegex(Hold,"disagrees"):
            self.service.reconcile623(1,a)

    def test_12_changed_challenge_denied(self):
        a=self.pending();self.service.db.execute("UPDATE consumed SET challenge=?",(N3,))
        with self.assertRaisesRegex(Hold,"challenge"):
            self.service.reconcile623(1,a)

    def test_13_wrong_previous_retained_ack_denied(self):
        a=self.pending()
        with self.assertRaises(Hold):self.service.reconcile623(1,a,a)

    def test_14_partial_stage_prefix_recovery(self):
        a=self.pending()
        stage=self.out/("."+ack_path(self.out,1).name+".stage")
        stage.write_bytes((raw(a)+b"\n")[:22])
        self.assertEqual(self.service.reconcile623(1,a)["status"],"NEW_EXACT")

    def test_15_divergent_orphan_stage_denied(self):
        a=self.pending()
        stage=self.out/("."+ack_path(self.out,1).name+".stage")
        stage.write_bytes(b"hostile")
        with self.assertRaisesRegex(Hold,"divergent orphaned"):
            self.service.reconcile623(1,a)

    def test_16_symlink_stage_denied(self):
        a=self.pending();stage=self.out/("."+ack_path(self.out,1).name+".stage")
        target=self.root/"foreign";target.write_bytes(raw(a)+b"\n")
        stage.symlink_to(target)
        with self.assertRaisesRegex(Hold,"symlinked"):
            self.service.reconcile623(1,a)

    def test_17_symlink_final_denied(self):
        a=self.pending();target=self.root/"foreign";target.write_bytes(raw(a)+b"\n")
        ack_path(self.out,1).symlink_to(target)
        with self.assertRaisesRegex(Hold,"symlinked"):
            self.service.reconcile623(1,a)

    def test_18_link_failure_preserves_complete_stage(self):
        a=self.pending()
        with patch("frozen_ack623.os.link",side_effect=OSError("injected link")):
            with self.assertRaisesRegex(OSError,"injected link"):
                self.service.reconcile623(1,a)
        self.assertFalse(ack_path(self.out,1).exists())
        self.assertEqual(self.service.reconcile623(1,a)["status"],"NEW_EXACT")

    def test_19_post_export_interruption_exact_readback(self):
        def stop(stage):
            if stage=="after_export_before_return":raise RuntimeError("post-export")
        with self.assertRaisesRegex(RuntimeError,"post-export"):
            self.consume(interrupt=stop)
        a=self.service.latest()[2];self.reopen()
        self.assertEqual(self.service.reconcile623(1,a)["status"],"EXISTING_EXACT")

    def test_20_replayed_recovery_challenge_denied(self):
        a=self.consume()["receipt"]
        with self.assertRaises(Hold):self.consume(N1,a)

    def test_21_second_ack_exact_predecessor(self):
        a=self.consume()["receipt"];b=self.consume(N2,a)
        self.assertEqual(b["receipt"]["body"]["previous_ack"],H(raw(a)))
        self.assertEqual(ack_path(self.out,2).read_bytes(),raw(b["receipt"])+b"\n")

    def test_22_older_valid_snapshot_denied_against_new_ack(self):
        a=self.consume()["receipt"]
        older=self.root/"older.db"
        with closing(sqlite3.connect(older)) as c:self.service.db.backup(c)
        b=self.consume(N2,a)["receipt"]
        self.service.close();self.service=None
        shutil.copyfile(older,self.db)
        for suffix in ("-wal","-shm"):
            side=Path(str(self.db)+suffix)
            if side.exists():side.unlink()
        self.service=FrozenAcknowledgment623(self.db,self.server,self.client.public_key(),
                                              SID,self.frozen.public,self.out)
        with self.assertRaisesRegex(Hold,"missing; no reconstruction"):
            self.service.reconcile623(2,b,a,self.seal)

    def test_23_missing_prior_local_ack_denied(self):
        a=self.consume()["receipt"];b=self.consume(N2,a)["receipt"]
        self.service.db.execute("DELETE FROM consumed WHERE ordinal=1")
        with self.assertRaisesRegex(Hold,"prior local"):
            self.service.reconcile623(2,b,a,self.seal)

    def test_24_after_restart_second_exact(self):
        a=self.consume()["receipt"];b=self.consume(N2,a)["receipt"]
        self.reopen()
        self.assertEqual(self.service.reconcile623(2,b,a,self.seal)["status"],"EXISTING_EXACT")

if __name__=="__main__":
    unittest.main(verbosity=2)
