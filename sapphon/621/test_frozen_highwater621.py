"""SAPPHON-621: 22 authentic verifier snapshot rollback and frozen-seal tests.

All keys, snapshot databases and seal paths are controlled by one CI
administrator. An external independent highwater store is NOT proven.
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
from frozen_highwater621 import FrozenHighwater621,seal_path,read_seal

W1="witness-alpha-621";W2="witness-bravo-621"
PUB="publication-witness-621";CID="custodian-local-621"
SID="sealed-verifier-621"
SRC=hashlib.sha256(b"original-source-621-controls").hexdigest()
A="original-challenge-62101";B="original-challenge-62102"
CA="custody-challenge-62101";CB="custody-challenge-62102"

class Frozen621Tests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name)
        self.keys={W1:Ed25519PrivateKey.generate(),W2:Ed25519PrivateKey.generate()}
        self.public=enroll(self.keys)
        self.origin=DualWitnessJournal(self.root/"origin.db",self.keys)
        self.addCleanup(self.origin.close)
        self.custkey=Ed25519PrivateKey.generate()
        self.exports=self.root/"exports";self.exports.mkdir()
        self.cust=Custodian618(self.root/"custody.db",self.exports,CID,
                               self.custkey,self.public)
        self.addCleanup(self.cust.close)
        self.publicationkey=Ed25519PrivateKey.generate()
        self.published=self.root/"publication";self.published.mkdir()
        self.publisher=PublicationCheckpoint619(self.published,PUB,self.publicationkey,
                           CID,self.exports,self.custkey.public_key(),self.public)
        self.ver_path=self.root/"verifier.db"
        self.ver=VerifierHighwater620(self.ver_path,PUB,self.publicationkey.public_key())
        self.addCleanup(lambda:self.ver.close() if self.ver else None)
        self.key=Ed25519PrivateKey.generate()
        self.seals=self.root/"sealed";self.seals.mkdir()
        self.frozen=FrozenHighwater621(self.seals,SID,self.key)
        self.first=self.origin.admit(A,SRC,None)
        self.cust.admit618(self.first,None,CA)
        self.export1=export_path(self.exports,CID,1).read_bytes()
        _,self.first_tip=self.publisher.issue(self.first,None,CA)

    def genesis(self):
        self.ver.admit(self.published,self.first,self.export1,None)
        return self.frozen.issue(self.ver)["tip"]

    def successor(self,first_seal):
        second=self.origin.admit(B,SRC,self.first)
        self.cust.admit618(second,self.first,CB)
        export2=export_path(self.exports,CID,2).read_bytes()
        _,pubtip=self.publisher.issue(second,self.first,CB,self.first_tip)
        self.ver.admit(self.published,second,export2,self.first_tip)
        seal=self.frozen.issue(self.ver,first_seal)["tip"]
        return second,export2,pubtip,seal

    def restart_verifier(self):
        if self.ver is not None:self.ver.close()
        self.ver=VerifierHighwater620(self.ver_path,PUB,self.publicationkey.public_key())

    def audit_second(self,seal1,seal2,pubtip):
        return self.frozen.audit(self.ver,2,pubtip,seal1,seal2)

    def test_01_genesis_signed_seal(self):
        tip=self.genesis()
        self.assertEqual(self.frozen.audit(self.ver,1,self.first_tip,None,tip)["status"],
                         "EXACT_TRUSTED_HIGHWATER_SEAL")

    def test_02_restarted_verifier_seal_readback(self):
        tip=self.genesis();self.restart_verifier()
        self.assertEqual(self.frozen.audit(self.ver,1,self.first_tip,None,tip)["seal_tip"],tip)

    def test_03_two_seals_historical_succession(self):
        first=self.genesis()
        _,_,pubtip,next_tip=self.successor(first)
        self.assertEqual(self.audit_second(first,next_tip,pubtip)["seal_tip"],next_tip)

    def test_04_restarted_second_highwater(self):
        first=self.genesis()
        _,_,pubtip,next_tip=self.successor(first)
        self.restart_verifier()
        self.assertEqual(self.audit_second(first,next_tip,pubtip)["ordinal"],2)

    def test_05_valid_older_sqlite_snapshot_denied_against_new_pin(self):
        seal1=self.genesis()
        backup=self.root/"older.db"
        with closing(sqlite3.connect(backup)) as dst:self.ver.db.backup(dst)
        _,_,pubtip,seal2=self.successor(seal1)
        self.ver.close();self.ver=None
        shutil.copyfile(backup,self.ver_path)
        for suffix in ("-wal","-shm"):
            sidecar=Path(str(self.ver_path)+suffix)
            if sidecar.exists():sidecar.unlink()
        self.restart_verifier()
        with self.assertRaisesRegex(Hold,"rolled back"):
            self.audit_second(seal1,seal2,pubtip)

    def test_06_snapshot_rollback_denied_after_reopen(self):
        seal1=self.genesis()
        backup=self.root/"older.db"
        with closing(sqlite3.connect(backup)) as dst:self.ver.db.backup(dst)
        _,_,pubtip,seal2=self.successor(seal1)
        self.ver.close();self.ver=None
        shutil.copyfile(backup,self.ver_path)
        for suffix in ("-wal","-shm"):
            sidecar=Path(str(self.ver_path)+suffix)
            if sidecar.exists():sidecar.unlink()
        self.restart_verifier()
        with self.assertRaises(Hold):
            self.audit_second(seal1,seal2,pubtip)

    def test_07_forged_current_seal_pin_denied(self):
        seal1=self.genesis()
        with self.assertRaisesRegex(Hold,"rolled back"):
            self.frozen.audit(self.ver,1,self.first_tip,None,"f"*64)

    def test_08_missing_current_seal_denied(self):
        self.genesis()
        with self.assertRaises(Hold):
            self.frozen.audit(self.ver,1,self.first_tip,None,None)

    def test_09_wrong_predecessor_seal_denied(self):
        seal1=self.genesis()
        self.ver.admit(self.published,self.first,self.export1,self.first_tip) if False else None
        with self.assertRaises(Hold):
            self.frozen.audit(self.ver,1,self.first_tip,"f"*64,seal1)

    def test_10_missing_seal_file_denied(self):
        seal1=self.genesis()
        seal_path(self.seals,SID,1).unlink()
        with self.assertRaisesRegex(Hold,"missing immutable"):
            self.frozen.audit(self.ver,1,self.first_tip,None,seal1)

    def test_11_substituted_seal_bytes_denied(self):
        seal1=self.genesis()
        p=seal_path(self.seals,SID,1);p.unlink();p.write_bytes(b'{"impostor":true}\n')
        with self.assertRaises(Hold):
            self.frozen.audit(self.ver,1,self.first_tip,None,seal1)

    def test_12_symlinked_seal_denied(self):
        seal1=self.genesis()
        p=seal_path(self.seals,SID,1)
        original=self.root/"original";original.write_bytes(p.read_bytes())
        p.unlink();p.symlink_to(original)
        with self.assertRaisesRegex(Hold,"missing immutable"):
            self.frozen.audit(self.ver,1,self.first_tip,None,seal1)

    def test_13_second_seal_prior_missing_denied(self):
        seal1=self.genesis()
        second=self.origin.admit(B,SRC,self.first)
        self.cust.admit618(second,self.first,CB)
        data=export_path(self.exports,CID,2).read_bytes()
        self.publisher.issue(second,self.first,CB,self.first_tip)
        self.ver.admit(self.published,second,data,self.first_tip)
        seal_path(self.seals,SID,1).unlink()
        with self.assertRaisesRegex(Hold,"prior sealed"):
            self.frozen.issue(self.ver,seal1)

    def test_14_duplicate_frozen_ordinal_denied(self):
        self.genesis()
        with self.assertRaisesRegex(Hold,"already frozen"):
            self.frozen.issue(self.ver)

    def test_15_different_signer_public_key_denied(self):
        seal1=self.genesis()
        fake=FrozenHighwater621(self.seals,SID,Ed25519PrivateKey.generate())
        with self.assertRaises(Hold):
            fake.audit(self.ver,1,self.first_tip,None,seal1)

    def test_16_enrollment_substitution_denied(self):
        seal1=self.genesis()
        wrong=FrozenHighwater621(self.seals,"foreign-seal-621",self.key)
        with self.assertRaisesRegex(Hold,"missing immutable"):
            wrong.audit(self.ver,1,self.first_tip,None,seal1)

    def test_17_tampered_verifier_tip_denied(self):
        seal1=self.genesis()
        self.ver.db.execute("UPDATE highwater SET tip=?",("f"*64,))
        with self.assertRaises(Hold):self.frozen.audit(self.ver,1,self.first_tip,None,seal1)

    def test_18_tampered_verifier_signed_receipt_denied(self):
        seal1=self.genesis()
        self.ver.db.execute("UPDATE highwater SET receipt=?",(b"{}",))
        with self.assertRaises(Hold):self.frozen.audit(self.ver,1,self.first_tip,None,seal1)

    def test_19_verifier_journal_loss_denied(self):
        seal1=self.genesis()
        self.ver.close();self.ver=None
        self.ver_path.unlink()
        for suffix in ("-wal","-shm"):
            p=Path(str(self.ver_path)+suffix)
            if p.exists():p.unlink()
        self.restart_verifier()
        with self.assertRaises(Hold):
            self.frozen.audit(self.ver,1,self.first_tip,None,seal1)

    def test_20_source_publication_missing_does_not_rewrite_seal(self):
        seal1=self.genesis()
        frozen_bytes=seal_path(self.seals,SID,1).read_bytes()
        self.published.joinpath(PUB+".000000000001.checkpoint.json").unlink()
        self.assertEqual(seal_path(self.seals,SID,1).read_bytes(),frozen_bytes)
        self.assertEqual(self.frozen.audit(self.ver,1,self.first_tip,None,seal1)["seal_tip"],seal1)

    def test_21_incomplete_stage_blocks_new_seal(self):
        self.ver.admit(self.published,self.first,self.export1,None)
        p=seal_path(self.seals,SID,1)
        self.seals.joinpath("."+p.name+".stage").write_bytes(b"orphan")
        with self.assertRaisesRegex(Hold,"unresolved seal stage"):
            self.frozen.issue(self.ver)
        self.assertFalse(p.exists())

    def test_22_original_signed_seal_byte_readback(self):
        seal1=self.genesis()
        signed,tip=read_seal(self.seals,SID,1,self.key.public_key(),self.first_tip,"0"*64)
        self.assertEqual(tip,seal1)
        self.assertEqual(signed["body"]["verifier_tip"],self.first_tip)

if __name__=="__main__":
    unittest.main(verbosity=2)
