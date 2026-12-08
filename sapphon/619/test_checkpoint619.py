"""SAPPHON-619 signed publication checkpoint and retained highwater tests.

Single-operator CI fixtures, not evidence of independent external custody.
"""
import copy
import hashlib
import shutil
import tempfile
import unittest
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from dual_highwater614 import DualWitnessJournal,enroll,H,raw
from custody_intake615 import Hold,export_path
from finalize618 import Custodian618
from checkpoint619 import PublicationCheckpoint619,checkpoint_path,read_checkpoint,GENESIS

W1="witness-alpha-619"
W2="witness-bravo-619"
ID="publication-witness-619"
CID="custodian-local-619"
SRC=hashlib.sha256(b"source-619-original-archive-evidence").hexdigest()
O1="original-challenge-61901";O2="original-challenge-61902"
C1="custody-challenge-61901";C2="custody-challenge-61902"

class Checkpoint619Tests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name)
        self.keys={W1:Ed25519PrivateKey.generate(),W2:Ed25519PrivateKey.generate()}
        self.public=enroll(self.keys)
        self.origin=DualWitnessJournal(self.root/"original.db",self.keys)
        self.addCleanup(self.origin.close)
        self.custkey=Ed25519PrivateKey.generate()
        self.originals=self.root/"original-exports";self.originals.mkdir()
        self.cust=Custodian618(self.root/"custody.db",self.originals,CID,
                               self.custkey,self.public)
        self.addCleanup(self.cust.close)
        self.pinnedkey=Ed25519PrivateKey.generate()
        self.retained=self.root/"retained";self.retained.mkdir()
        self.cp=PublicationCheckpoint619(self.retained,ID,self.pinnedkey,CID,
                                          self.originals,self.custkey.public_key(),
                                          self.public)
        self.first=self.origin.admit(O1,SRC,None)
        self.cust.admit618(self.first,None,C1)

    def issue_first(self):
        return self.cp.issue(self.first,None,C1)

    def second(self):
        next_pair=self.origin.admit(O2,SRC,self.first)
        self.cust.admit618(next_pair,self.first,C2)
        return next_pair

    def test_01_genesis_signed_checkpoint(self):
        r,tip=self.issue_first()
        self.assertEqual(r["body"]["prior_checkpoint"],GENESIS)
        self.assertEqual(self.cp.audit(self.first,None,C1,None,tip)["status"],
                         "EXACT_SIGNED_CHECKPOINT")

    def test_02_export_hash_matches_original_exact_bytes(self):
        r,_=self.issue_first()
        self.assertEqual(r["body"]["export_sha256"],
                         H(export_path(self.originals,CID,1).read_bytes()))

    def test_03_cross_session_readback_with_pin(self):
        _,tip=self.issue_first()
        other=PublicationCheckpoint619(self.retained,ID,self.pinnedkey,CID,
                                        self.originals,self.custkey.public_key(),
                                        self.public)
        self.assertEqual(other.audit(self.first,None,C1,None,tip)["checkpoint_tip"],tip)

    def test_04_exact_second_checkpoint_ancestry(self):
        _,tip=self.issue_first()
        second=self.second()
        r,next_tip=self.cp.issue(second,self.first,C2,tip)
        self.assertEqual(r["body"]["prior_checkpoint"],tip)
        self.assertEqual(self.cp.audit(second,self.first,C2,tip,next_tip)["checkpoint_tip"],
                         next_tip)

    def test_05_missing_predecessor_pin_denied(self):
        self.issue_first();second=self.second()
        with self.assertRaisesRegex(Hold,"trusted previous"):
            self.cp.issue(second,self.first,C2,None)

    def test_06_wrong_predecessor_pin_denied(self):
        self.issue_first();second=self.second()
        with self.assertRaises(Hold):self.cp.issue(second,self.first,C2,"a"*64)

    def test_07_duplicate_ordinal_denied(self):
        self.issue_first()
        with self.assertRaisesRegex(Hold,"already exists"):self.issue_first()

    def test_08_forged_checkpoint_contents_denied(self):
        _,tip=self.issue_first()
        p=checkpoint_path(self.retained,ID,1)
        p.unlink();p.write_bytes(b'{"forged":true}\n')
        with self.assertRaises(Hold):self.cp.audit(self.first,None,C1,None,tip)

    def test_09_missing_checkpoint_denied(self):
        _,tip=self.issue_first()
        checkpoint_path(self.retained,ID,1).unlink()
        with self.assertRaisesRegex(Hold,"missing retained"):
            self.cp.audit(self.first,None,C1,None,tip)

    def test_10_symlink_checkpoint_denied(self):
        _,tip=self.issue_first()
        p=checkpoint_path(self.retained,ID,1)
        backup=self.root/"backup";backup.write_bytes(p.read_bytes())
        p.unlink();p.symlink_to(backup)
        with self.assertRaisesRegex(Hold,"missing retained"):
            self.cp.audit(self.first,None,C1,None,tip)

    def test_11_wrong_public_key_denied(self):
        _,tip=self.issue_first()
        attacker=PublicationCheckpoint619(self.retained,ID,Ed25519PrivateKey.generate(),CID,
                                          self.originals,self.custkey.public_key(),self.public)
        with self.assertRaises(Hold):attacker.audit(self.first,None,C1,None,tip)

    def test_12_wrong_current_trusted_highwater_denied(self):
        self.issue_first()
        with self.assertRaisesRegex(Hold,"rolled back"):
            self.cp.audit(self.first,None,C1,None,"f"*64)

    def test_13_source_export_replacement_denied(self):
        _,tip=self.issue_first()
        p=export_path(self.originals,CID,1)
        p.unlink();p.write_bytes(b"forged original")
        with self.assertRaises(Hold):self.cp.audit(self.first,None,C1,None,tip)

    def test_14_missing_original_source_export_denied(self):
        _,tip=self.issue_first()
        export_path(self.originals,CID,1).unlink()
        with self.assertRaisesRegex(Hold,"missing retained"):
            self.cp.audit(self.first,None,C1,None,tip)

    def test_15_wrong_original_pair_denied(self):
        _,tip=self.issue_first()
        forged=copy.deepcopy(self.first);forged["signatures"][W1]=""
        with self.assertRaises(Hold):self.cp.audit(forged,None,C1,None,tip)

    def test_16_source_journal_loss_does_not_change_retained_receipt(self):
        _,tip=self.issue_first()
        old=checkpoint_path(self.retained,ID,1).read_bytes()
        # The original journal is unrelated to the published export and retained checkpoint.
        self.origin.close()
        self.origin=DualWitnessJournal(self.root/"replaced-origin.db",self.keys)
        self.addCleanup(self.origin.close)
        self.assertEqual(checkpoint_path(self.retained,ID,1).read_bytes(),old)
        self.assertEqual(self.cp.audit(self.first,None,C1,None,tip)["checkpoint_tip"],tip)

    def test_17_wrong_original_custody_challenge_denied(self):
        _,tip=self.issue_first()
        with self.assertRaises(Hold):
            self.cp.audit(self.first,None,C2,None,tip)

    def test_18_untrusted_latest_checkpoint_rejected(self):
        _,tip1=self.issue_first();second=self.second()
        _,tip2=self.cp.issue(second,self.first,C2,tip1)
        with self.assertRaisesRegex(Hold,"rolled back"):
            self.cp.audit(self.first,None,C1,None,tip2)

    def test_19_duplicate_witness_key_denied(self):
        with self.assertRaisesRegex(Hold,"not distinct"):
            PublicationCheckpoint619(self.retained,ID,self.custkey,CID,
                self.originals,self.custkey.public_key(),self.public)

    def test_20_missing_orphan_stage_blocks_publication(self):
        stage=self.retained/("."+checkpoint_path(self.retained,ID,1).name+".stage")
        stage.write_bytes(b"unfinished")
        with self.assertRaisesRegex(Hold,"unresolved checkpoint stage"):
            self.issue_first()
        self.assertFalse(checkpoint_path(self.retained,ID,1).exists())

    def test_21_forged_prior_checkpoint_denied(self):
        _,tip=self.issue_first();second=self.second()
        path=checkpoint_path(self.retained,ID,1)
        data=path.read_bytes()
        path.unlink();path.write_bytes(b"corrupted")
        with self.assertRaises(Hold):self.cp.issue(second,self.first,C2,tip)
        self.assertFalse(checkpoint_path(self.retained,ID,2).exists())

    def test_22_exact_original_export_survives_restart(self):
        _,tip=self.issue_first()
        self.cust.close()
        self.cust=Custodian618(self.root/"custody.db",self.originals,CID,
                              self.custkey,self.public)
        self.addCleanup(self.cust.close)
        self.assertEqual(self.cp.audit(self.first,None,C1,None,tip)["checkpoint_tip"],tip)

if __name__=="__main__":
    unittest.main(verbosity=2)
