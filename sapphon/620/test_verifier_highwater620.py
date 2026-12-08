"""SAPPHON-620: verifier owned pinned highwater and rollback tests.

CI holds ALL credentials and pin stores, so external independence is HOLD.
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
from checkpoint619 import PublicationCheckpoint619,checkpoint_path
from verifier_highwater620 import VerifierHighwater620

W1="witness-alpha-620";W2="witness-bravo-620"
PUB="publication-witness-620";CID="custodian-local-620"
SRC=hashlib.sha256(b"authenticated-published-source-620").hexdigest()
A="original-challenge-62001";B="original-challenge-62002"
CA="custody-challenge-62001";CB="custody-challenge-62002"

class Highwater620Tests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name)
        self.keys={W1:Ed25519PrivateKey.generate(),W2:Ed25519PrivateKey.generate()}
        self.keys_public=enroll(self.keys)
        self.origin=DualWitnessJournal(self.root/"origin.db",self.keys)
        self.addCleanup(self.origin.close)
        self.custkey=Ed25519PrivateKey.generate()
        self.export_dir=self.root/"export";self.export_dir.mkdir()
        self.cust=Custodian618(self.root/"cust.db",self.export_dir,CID,
                               self.custkey,self.keys_public)
        self.addCleanup(self.cust.close)
        self.pubkey=Ed25519PrivateKey.generate()
        self.public_dir=self.root/"published";self.public_dir.mkdir()
        self.pub=PublicationCheckpoint619(self.public_dir,PUB,self.pubkey,CID,
                   self.export_dir,self.custkey.public_key(),self.keys_public)
        self.verifier_path=self.root/"verifier.db"
        self.ver=VerifierHighwater620(self.verifier_path,PUB,self.pubkey.public_key())
        self.addCleanup(lambda:self.ver.close() if self.ver else None)
        self.pair=self.origin.admit(A,SRC,None)
        self.cust.admit618(self.pair,None,CA)
        self.export=self.export_bytes(1)
        _,self.first_tip=self.pub.issue(self.pair,None,CA)

    def export_bytes(self,seq):
        return export_path(self.export_dir,CID,seq).read_bytes()

    def admit_first(self):
        return self.ver.admit(self.public_dir,self.pair,self.export,None)

    def second(self):
        second=self.origin.admit(B,SRC,self.pair)
        self.cust.admit618(second,self.pair,CB)
        _,tip=self.pub.issue(second,self.pair,CB,self.first_tip)
        return second,self.export_bytes(2),tip

    def restart(self):
        self.ver.close()
        self.ver=VerifierHighwater620(self.verifier_path,PUB,self.pubkey.public_key())

    def test_01_genesis_trusted_pin(self):
        self.assertEqual(self.admit_first()["tip"],self.first_tip)

    def test_02_restart_exact_readback(self):
        self.admit_first();self.restart()
        self.assertEqual(self.ver.audit(self.public_dir,self.pair,self.export,self.first_tip)
                         ["status"],"EXACT_RETAINED_VERIFIER_HIGHWATER")

    def test_03_second_checkpoint_exact_ancestry(self):
        self.admit_first();second,data,tip=self.second()
        self.assertEqual(self.ver.admit(self.public_dir,second,data,self.first_tip)["tip"],tip)

    def test_04_second_checkpoint_reopen_audit(self):
        self.admit_first();second,data,tip=self.second()
        self.ver.admit(self.public_dir,second,data,self.first_tip)
        self.restart()
        self.assertEqual(self.ver.audit(self.public_dir,second,data,tip)["tip"],tip)

    def test_05_duplicate_checkpoint_refused(self):
        self.admit_first()
        with self.assertRaises(Hold):
            self.admit_first()

    def test_06_wrong_current_anchor_refused(self):
        self.admit_first()
        with self.assertRaisesRegex(Hold,"trusted external"):
            self.ver.audit(self.public_dir,self.pair,self.export,"f"*64)

    def test_07_missing_current_anchor_refused(self):
        self.admit_first()
        with self.assertRaisesRegex(Hold,"trusted external"):
            self.ver.audit(self.public_dir,self.pair,self.export,None)

    def test_08_verifier_database_deletion_denied_by_anchor(self):
        self.admit_first()
        self.ver.close();self.ver=None
        self.verifier_path.unlink()
        for suffix in ("-wal","-shm"):
            side=Path(str(self.verifier_path)+suffix)
            if side.exists():side.unlink()
        self.ver=VerifierHighwater620(self.verifier_path,PUB,self.pubkey.public_key())
        with self.assertRaisesRegex(Hold,"rollback or loss"):
            self.ver.audit(self.public_dir,self.pair,self.export,self.first_tip)

    def test_09_source_checkpoint_missing_denied(self):
        self.admit_first()
        checkpoint_path(self.public_dir,PUB,1).unlink()
        with self.assertRaisesRegex(Hold,"missing retained"):
            self.ver.audit(self.public_dir,self.pair,self.export,self.first_tip)

    def test_10_source_checkpoint_substitution_denied(self):
        self.admit_first()
        path=checkpoint_path(self.public_dir,PUB,1)
        path.unlink();path.write_bytes(b"forgery")
        with self.assertRaises(Hold):
            self.ver.audit(self.public_dir,self.pair,self.export,self.first_tip)

    def test_11_wrong_export_bytes_denied(self):
        self.admit_first()
        with self.assertRaises(Hold):
            self.ver.audit(self.public_dir,self.pair,b"substituted",self.first_tip)

    def test_12_wrong_original_pair_denied(self):
        self.admit_first()
        altered=copy.deepcopy(self.pair);altered["body"]["source_sha256"]="0"*64
        with self.assertRaises(Hold):
            self.ver.audit(self.public_dir,altered,self.export,self.first_tip)

    def test_13_wrong_public_key_reenrollment_denied(self):
        self.admit_first()
        self.ver.close();self.ver=None
        with self.assertRaisesRegex(Hold,"enrollment substituted"):
            VerifierHighwater620(self.verifier_path,PUB,Ed25519PrivateKey.generate().public_key())
        self.ver=VerifierHighwater620(self.verifier_path,PUB,self.pubkey.public_key())

    def test_14_wrong_witness_id_reenrollment_denied(self):
        self.admit_first()
        self.ver.close();self.ver=None
        with self.assertRaisesRegex(Hold,"enrollment substituted"):
            VerifierHighwater620(self.verifier_path,"foreign-witness-620",self.pubkey.public_key())
        self.ver=VerifierHighwater620(self.verifier_path,PUB,self.pubkey.public_key())

    def test_15_verifier_tip_digest_mutation_denied(self):
        self.admit_first()
        self.ver.db.execute("UPDATE highwater SET tip=?",("f"*64,))
        with self.assertRaisesRegex(Hold,"retained signed"):
            self.ver.audit(self.public_dir,self.pair,self.export,self.first_tip)

    def test_16_verifier_receipt_mutation_denied(self):
        self.admit_first()
        self.ver.db.execute("UPDATE highwater SET receipt=?",(b"{}",))
        with self.assertRaises(Hold):
            self.ver.audit(self.public_dir,self.pair,self.export,self.first_tip)

    def test_17_stale_first_checkpoint_after_second_denied(self):
        self.admit_first();second,data,tip=self.second()
        self.ver.admit(self.public_dir,second,data,self.first_tip)
        with self.assertRaisesRegex(Hold,"stale ordinal"):
            self.ver.audit(self.public_dir,self.pair,self.export,tip)

    def test_18_second_checkpoint_wrong_anchor_denied(self):
        self.admit_first();second,data,tip=self.second()
        with self.assertRaisesRegex(Hold,"trusted external"):
            self.ver.admit(self.public_dir,second,data,"e"*64)

    def test_19_skipped_second_checkpoint_denied(self):
        self.admit_first();second,data,tip=self.second()
        self.ver.db.execute("UPDATE highwater SET ordinal=0")
        with self.assertRaises(Hold):
            self.ver.admit(self.public_dir,second,data,self.first_tip)

    def test_20_missing_source_journal_does_not_erase_verifier_pin(self):
        self.admit_first()
        self.origin.close()
        self.origin=DualWitnessJournal(self.root/"new-origin.db",self.keys)
        self.addCleanup(self.origin.close)
        self.assertEqual(self.ver.audit(self.public_dir,self.pair,self.export,self.first_tip)
                         ["tip"],self.first_tip)

    def test_21_changed_predecessor_pin_denied(self):
        self.admit_first();second,data,tip=self.second()
        self.ver.db.execute("UPDATE highwater SET predecessor=?",("a"*64,))
        self.ver.admit(self.public_dir,second,data,self.first_tip)
        with self.assertRaises(Hold):
            self.ver.audit(self.public_dir,self.pair,self.export,tip)

    def test_22_untrusted_source_symlink_denied(self):
        self.admit_first()
        p=checkpoint_path(self.public_dir,PUB,1)
        duplicate=self.root/"dup";duplicate.write_bytes(p.read_bytes())
        p.unlink();p.symlink_to(duplicate)
        with self.assertRaises(Hold):
            self.ver.audit(self.public_dir,self.pair,self.export,self.first_tip)

if __name__=="__main__":
    unittest.main(verbosity=2)
