"""SAPPHON-624: 22 tests for signed exported recovery-ack highwater.

All keys and directories are CI-controlled and do not constitute external
independent custody.
"""
import copy
import hashlib
import shutil
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from dual_highwater614 import DualWitnessJournal,enroll,H,raw
from custody_intake615 import Hold,export_path
from finalize618 import Custodian618
from checkpoint619 import PublicationCheckpoint619
from verifier_highwater620 import VerifierHighwater620
from frozen_highwater621 import FrozenHighwater621
from recovery_consumption622 import signed_request,GENESIS
from frozen_ack623 import FrozenAcknowledgment623,ack_path
from ack_highwater624 import AckHighwater624,checkpoint_path,exact_ack

W1="witness-alpha-624";W2="witness-bravo-624"
PUB="publication-witness-624";CID="custodian-local-624";SID="sealed-verifier-624"
HID="ack-highwater-624"
SRC=hashlib.sha256(b"original-source-624").hexdigest()
O="original-challenge-62401";C="custody-challenge-62401"
N1="recovery-challenge-62401";N2="recovery-challenge-62402"

class Highwater624Tests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name)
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
        self.sealdir=self.root/"seals";self.sealdir.mkdir()
        self.frozen=FrozenHighwater621(self.sealdir,SID,sealkey)
        self.seal=self.frozen.issue(self.ver)["tip"]
        self.ptip=ptip
        self.server=Ed25519PrivateKey.generate()
        self.client=Ed25519PrivateKey.generate()
        self.db=self.root/"recovery.db"
        self.acks=self.root/"ack-export";self.acks.mkdir()
        self.service=FrozenAcknowledgment623(self.db,self.server,self.client.public_key(),
                                     SID,sealkey.public_key(),self.acks)
        self.addCleanup(lambda:self.service.close() if self.service else None)
        self.key=Ed25519PrivateKey.generate()
        self.retained=self.root/"highwater";self.retained.mkdir()
        self.high=AckHighwater624(self.retained,HID,self.key,self.acks,
                                  self.server.public_key(),self.client.public_key(),SID)

    def consume(self,nonce=N1,prior=None):
        sig=signed_request(self.client,nonce,self.seal,
                           GENESIS if prior is None else H(raw(prior)))
        return self.service.consume623(self.ver,self.frozen,self.sealdir,1,
                                       self.ptip,self.seal,nonce,sig,prior)["receipt"]

    def first(self):
        self.a=self.consume()
        self.one=self.high.issue(1)["tip"]
        return self.one

    def second(self):
        a=self.consume()
        tip1=self.high.issue(1)["tip"]
        b=self.consume(N2,a)
        tip2=self.high.issue(2,tip1,H(raw(a)))["tip"]
        return a,b,tip1,tip2

    def test_01_genesis_checkpoint(self):
        tip=self.first()
        self.assertEqual(self.high.audit(1,tip)["status"],"EXACT_RETAINED_ACK_HIGHWATER")

    def test_02_original_ack_bytes_pinned(self):
        tip=self.first()
        _,_,digest=exact_ack(self.acks,1,self.server.public_key(),self.client.public_key(),SID)
        self.assertEqual(self.high.audit(1,tip)["ack_sha256"],digest)

    def test_03_two_checkpoint_ancestry(self):
        a,b,t1,t2=self.second()
        self.assertEqual(self.high.audit(2,t2,t1,H(raw(a)))["tip"],t2)

    def test_04_restart_source_journal_exact(self):
        tip=self.first()
        self.service.close()
        self.service=FrozenAcknowledgment623(self.db,self.server,self.client.public_key(),
                                              SID,self.frozen.public,self.acks)
        self.assertEqual(self.high.audit(1,tip,original_journal=self.service)["tip"],tip)

    def test_05_original_source_journal_lost_denied(self):
        tip=self.first()
        self.service.close();self.service=None
        self.db.unlink()
        for suffix in ("-wal","-shm"):
            side=Path(str(self.db)+suffix)
            if side.exists():side.unlink()
        self.service=FrozenAcknowledgment623(self.db,self.server,self.client.public_key(),
                                              SID,self.frozen.public,self.acks)
        with self.assertRaisesRegex(Hold,"original journal rollback"):
            self.high.audit(1,tip,original_journal=self.service)

    def test_06_older_valid_snapshot_denied(self):
        a=self.consume();t1=self.high.issue(1)["tip"]
        old=self.root/"old.db"
        with closing(sqlite3.connect(old)) as dest:self.service.db.backup(dest)
        b=self.consume(N2,a);t2=self.high.issue(2,t1,H(raw(a)))["tip"]
        self.service.close();self.service=None
        shutil.copyfile(old,self.db)
        for suffix in ("-wal","-shm"):
            side=Path(str(self.db)+suffix)
            if side.exists():side.unlink()
        self.service=FrozenAcknowledgment623(self.db,self.server,self.client.public_key(),
                                              SID,self.frozen.public,self.acks)
        with self.assertRaisesRegex(Hold,"original journal rollback"):
            self.high.audit(2,t2,t1,H(raw(a)),self.service)

    def test_07_wrong_current_trusted_pin_denied(self):
        self.first()
        with self.assertRaisesRegex(Hold,"retained checkpoint rollback"):
            self.high.audit(1,"f"*64)

    def test_08_missing_original_ack_denied(self):
        tip=self.first()
        ack_path(self.acks,1).unlink()
        with self.assertRaisesRegex(Hold,"original acknowledgment export missing"):
            self.high.audit(1,tip)

    def test_09_substituted_original_ack_denied(self):
        tip=self.first()
        p=ack_path(self.acks,1)
        p.unlink();p.write_bytes(b"substituted")
        with self.assertRaises(Hold):self.high.audit(1,tip)

    def test_10_symlinked_original_ack_denied(self):
        tip=self.first()
        p=ack_path(self.acks,1)
        other=self.root/"other";other.write_bytes(p.read_bytes())
        p.unlink();p.symlink_to(other)
        with self.assertRaises(Hold):self.high.audit(1,tip)

    def test_11_missing_checkpoint_denied(self):
        tip=self.first()
        checkpoint_path(self.retained,HID,1).unlink()
        with self.assertRaisesRegex(Hold,"retained checkpoint missing"):
            self.high.audit(1,tip)

    def test_12_substituted_checkpoint_denied(self):
        tip=self.first()
        p=checkpoint_path(self.retained,HID,1)
        p.unlink();p.write_bytes(b"{}")
        with self.assertRaises(Hold):self.high.audit(1,tip)

    def test_13_symlinked_checkpoint_denied(self):
        tip=self.first()
        p=checkpoint_path(self.retained,HID,1)
        other=self.root/"other";other.write_bytes(p.read_bytes())
        p.unlink();p.symlink_to(other)
        with self.assertRaises(Hold):self.high.audit(1,tip)

    def test_14_wrong_checkpoint_signer_denied(self):
        tip=self.first()
        wrong=AckHighwater624(self.retained,HID,Ed25519PrivateKey.generate(),
                               self.acks,self.server.public_key(),self.client.public_key(),SID)
        with self.assertRaises(Hold):wrong.audit(1,tip)

    def test_15_duplicate_checkpoint_refused(self):
        self.first()
        with self.assertRaisesRegex(Hold,"existing checkpoint"):
            self.high.issue(1)

    def test_16_second_without_previous_pin_denied(self):
        a=self.consume();self.high.issue(1);self.consume(N2,a)
        with self.assertRaisesRegex(Hold,"trusted predecessor pins"):
            self.high.issue(2)

    def test_17_wrong_prior_checkpoint_denied(self):
        a=self.consume();self.high.issue(1);self.consume(N2,a)
        with self.assertRaises(Hold):self.high.issue(2,"f"*64,H(raw(a)))

    def test_18_wrong_previous_ack_denied(self):
        a=self.consume();t1=self.high.issue(1)["tip"];self.consume(N2,a)
        with self.assertRaises(Hold):self.high.issue(2,t1,"f"*64)

    def test_19_existing_stage_blocks_issue(self):
        self.consume()
        target=checkpoint_path(self.retained,HID,1)
        (self.retained/("."+target.name+".stage")).write_bytes(b"orphan")
        with self.assertRaisesRegex(Hold,"unresolved checkpoint stage"):
            self.high.issue(1)

    def test_20_substituted_journal_ack_denied(self):
        tip=self.first()
        self.service.db.execute("UPDATE consumed SET acknowledgment=?",(b"{}",))
        with self.assertRaises(Hold):self.high.audit(1,tip,original_journal=self.service)

    def test_21_valid_export_without_journal_is_not_independent_finality(self):
        tip=self.first()
        self.assertEqual(self.high.audit(1,tip)["independent_custody"],"HOLD")

    def test_22_new_process_checkpoint_readback(self):
        tip=self.first()
        separate=AckHighwater624(self.retained,HID,self.key,self.acks,
                     self.server.public_key(),self.client.public_key(),SID)
        self.assertEqual(separate.audit(1,tip)["tip"],tip)

if __name__=="__main__":
    unittest.main(verbosity=2)
