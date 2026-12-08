"""SAPPHON-615 local detached receipt custody adversarial qualification.

All keys and data are CI-controlled. An additional export directory is not
evidence of a truly independent custodian or physical highwater retention.
"""
import base64
import copy
import hashlib
import json
import shutil
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from dual_highwater614 import DualWitnessJournal,enroll,H,pair_tip
from custody_intake615 import (Custodian,Hold,export_path,read_export,
                               verify_attestation,raw)

ALPHA="witness-alpha-615"
BRAVO="witness-bravo-615"
CUSTODIAN="custodian-615-test"
SOURCE=hashlib.sha256(b"actual-pinned-source-historical-receipt-615").hexdigest()
A="original-challenge-615-0001"
B="original-challenge-615-0002"
CH1="custody-challenge-615-01"
CH2="custody-challenge-615-02"

class Custody615Tests(unittest.TestCase):
    def setUp(self):
        self.t=tempfile.TemporaryDirectory()
        self.addCleanup(self.t.cleanup)
        self.root=Path(self.t.name)
        self.keys={ALPHA:Ed25519PrivateKey.generate(),
                   BRAVO:Ed25519PrivateKey.generate()}
        self.pubs=enroll(self.keys)
        self.origin=DualWitnessJournal(self.root/"original.sqlite",self.keys)
        self.addCleanup(self.origin.close)
        self.key=Ed25519PrivateKey.generate()
        self.directory=self.root/"retained";self.directory.mkdir()
        self.dbpath=self.root/"custody.sqlite"
        self.c=Custodian(self.dbpath,self.directory,CUSTODIAN,self.key,self.pubs)
        self.addCleanup(lambda: self.c.close() if self.c is not None else None)

    def origin_pair(self):
        return self.origin.admit(A,SOURCE,None)

    def second_pair(self,first):
        return self.origin.admit(B,SOURCE,first)

    def take(self,paired,predecessor=None,challenge=CH1):
        return self.c.attest(paired,predecessor,challenge)

    def reopen(self):
        self.c.close()
        self.c=Custodian(self.dbpath,self.directory,CUSTODIAN,self.key,self.pubs)

    def test_01_detached_export_signed_and_readback(self):
        p=self.origin_pair()
        r=self.take(p)
        got,tip=read_export(self.directory,CUSTODIAN,1,self.key.public_key(),
                            p,None,self.pubs,CH1)
        self.assertEqual(r,got)
        self.assertEqual(tip,H(raw(got)))

    def test_02_two_original_signatures_required(self):
        p=self.origin_pair();p["signatures"].pop(BRAVO)
        with self.assertRaises(Hold):self.take(p)
        self.assertFalse(export_path(self.directory,CUSTODIAN,1).exists())

    def test_03_two_exports_monotonic_with_exact_ancestry(self):
        a=self.origin_pair();self.take(a)
        b=self.second_pair(a);self.take(b,a,CH2)
        self.assertEqual(read_export(self.directory,CUSTODIAN,2,self.key.public_key(),
                                    b,a,self.pubs,CH2)[0]["body"]["previous_tip"],pair_tip(a))

    def test_04_replayed_consumed_challenge_denied_after_restart(self):
        a=self.origin_pair();self.take(a);self.reopen()
        with self.assertRaises(Hold):self.take(a)

    def test_05_substituted_custodian_key_denied(self):
        a=self.origin_pair();r=self.take(a)
        with self.assertRaises(Hold):
            verify_attestation(r,Ed25519PrivateKey.generate().public_key(),
                               CUSTODIAN,a,None,self.pubs,CH1)

    def test_06_substituted_custodian_identity_denied(self):
        a=self.origin_pair();r=self.take(a)
        with self.assertRaisesRegex(Hold,"enrollment"):
            verify_attestation(r,self.key.public_key(),"custodian-foreign-615",
                               a,None,self.pubs,CH1)

    def test_07_substituted_source_receipt_denied(self):
        a=self.origin_pair();r=self.take(a)
        bad=copy.deepcopy(a);bad["body"]["source_sha256"]="a"*64
        with self.assertRaises(Hold):
            verify_attestation(r,self.key.public_key(),CUSTODIAN,
                               bad,None,self.pubs,CH1)

    def test_08_different_challenge_denied(self):
        a=self.origin_pair();r=self.take(a)
        with self.assertRaisesRegex(Hold,"challenge"):
            verify_attestation(r,self.key.public_key(),CUSTODIAN,
                               a,None,self.pubs,CH2)

    def test_09_altered_export_denied(self):
        a=self.origin_pair();self.take(a)
        path=export_path(self.directory,CUSTODIAN,1)
        path.unlink();path.write_text('{"counterfeit":true}\n')
        with self.assertRaises(Hold):
            read_export(self.directory,CUSTODIAN,1,self.key.public_key(),
                        a,None,self.pubs,CH1)

    def test_10_missing_export_denied(self):
        a=self.origin_pair()
        with self.assertRaisesRegex(Hold,"missing retained"):
            read_export(self.directory,CUSTODIAN,1,self.key.public_key(),
                        a,None,self.pubs)

    def test_11_symlink_export_denied(self):
        a=self.origin_pair()
        fake=self.root/"fake";fake.write_text("{}")
        export_path(self.directory,CUSTODIAN,1).symlink_to(fake)
        with self.assertRaisesRegex(Hold,"missing retained"):
            read_export(self.directory,CUSTODIAN,1,self.key.public_key(),a,None,self.pubs)

    def test_12_duplicate_export_path_denied(self):
        a=self.origin_pair();self.take(a)
        with self.assertRaisesRegex(Hold,"already exists"):
            self.take(a)

    def test_13_changed_enrollment_after_reopen_denied(self):
        self.c.close();self.c=None
        with self.assertRaisesRegex(Hold,"enrollment substitution"):
            Custodian(self.dbpath,self.directory,CUSTODIAN,
                      Ed25519PrivateKey.generate(),self.pubs)
        self.c=Custodian(self.dbpath,self.directory,CUSTODIAN,self.key,self.pubs)

    def test_14_custodian_cannot_reuse_origin_witness_key(self):
        self.c.close();self.c=None
        with self.assertRaisesRegex(Hold,"distinct"):
            Custodian(self.dbpath,self.directory,CUSTODIAN,
                      self.keys[ALPHA],self.pubs)
        self.c=Custodian(self.dbpath,self.directory,CUSTODIAN,self.key,self.pubs)

    def test_15_source_database_rollback_does_not_replace_export(self):
        a=self.origin_pair();r=self.take(a)
        with closing(sqlite3.connect(self.root/"old-original.db")) as old:
            self.origin.db.backup(old)
        b=self.second_pair(a);self.take(b,a,CH2)
        self.origin.close()
        self.origin=DualWitnessJournal(self.root/"restored-separate.sqlite",self.keys)
        self.addCleanup(self.origin.close)
        # Original journal may be replaced; a separately retained copy still has both.
        self.assertEqual(read_export(self.directory,CUSTODIAN,2,self.key.public_key(),
                                     b,a,self.pubs,CH2)[0]["body"]["seq"],2)

    def test_16_forged_predecessor_denied(self):
        a=self.origin_pair();b=self.second_pair(a)
        fake=copy.deepcopy(a);fake["signatures"][ALPHA]=""
        with self.assertRaises(Hold):self.take(b,fake,CH2)

    def test_17_source_ordinal_reuse_denied(self):
        a=self.origin_pair();self.take(a)
        with self.assertRaises(Hold):
            self.take(a,challenge=CH2)

    def test_18_invalid_custody_nonce_denied(self):
        a=self.origin_pair()
        with self.assertRaisesRegex(Hold,"challenge"):
            self.take(a,challenge="x")

    def test_19_no_custodian_export_on_bad_source(self):
        a=self.origin_pair()
        bad=copy.deepcopy(a);bad["body"]["seq"]=999
        with self.assertRaises(Hold):self.take(bad)
        self.assertEqual(list(self.directory.iterdir()),[])

    def test_20_failed_export_does_not_reallow_challenge(self):
        a=self.origin_pair()
        # Inject an OS write failure after local consume but before receipt export.
        import custody_intake615 as m
        original_open=m.os.open
        def deny(path,*args,**kwargs):
            if str(path).endswith(".json"):raise OSError("injected export failure")
            return original_open(path,*args,**kwargs)
        with patch.object(m.os,"open",side_effect=deny):
            with self.assertRaisesRegex(OSError,"export failure"):self.take(a)
        with self.assertRaisesRegex(Hold,"consumed"):
            self.take(a)
        self.assertFalse(export_path(self.directory,CUSTODIAN,1).exists())

if __name__=="__main__":
    unittest.main(verbosity=2)
