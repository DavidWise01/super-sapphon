"""SAPPHON-616: 20 local recovery admission and retained readback adversarial tests.

The original, custodian and recovery signers are all local CI fixtures,
not independent operators or externally retained historical highwater.
"""
import base64
import copy
import hashlib
import sqlite3
import tempfile
import unittest
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from dual_highwater614 import DualWitnessJournal, enroll, H, raw
from custody_intake615 import Custodian, Hold, export_path
from recovery616 import Recovery616, signed_request, verify_response

W1="witness-alpha-616"
W2="witness-bravo-616"
CID="custodian-616-local"
ORIGINAL="original-challenge-61601"
CUSTODY="custody-challenge-61601"
RC1="recovery-challenge-61601"
RC2="recovery-challenge-61602"
SOURCE=hashlib.sha256(b"frozen-original-source-616").hexdigest()

class Recovery616Tests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name)
        self.keys={W1:Ed25519PrivateKey.generate(),W2:Ed25519PrivateKey.generate()}
        self.pubs=enroll(self.keys)
        self.origin=DualWitnessJournal(self.root/"origin.db",self.keys)
        self.addCleanup(self.origin.close)
        self.cust_key=Ed25519PrivateKey.generate()
        self.client_key=Ed25519PrivateKey.generate()
        self.directory=self.root/"exports";self.directory.mkdir()
        self.cust=Custodian(self.root/"custody.db",self.directory,CID,self.cust_key,self.pubs)
        self.addCleanup(self.cust.close)
        self.pair=self.origin.admit(ORIGINAL,SOURCE,None)
        self.record=self.cust.attest(self.pair,None,CUSTODY)
        self.export_sha=H(raw(self.record))
        self.db=self.root/"recovery.db"
        self.rec=Recovery616(self.db,self.directory,CID,self.cust_key,
                             self.pubs,self.client_key.public_key())
        self.addCleanup(lambda:self.rec.close() if self.rec else None)

    def request(self,challenge=RC1,ordinal=1,expected=None,key=None):
        return signed_request(key or self.client_key,challenge,ordinal,
                              expected or self.export_sha)

    def read(self,challenge=RC1,signature=None,expected=None,paired=None,
             ordinal=1,original_challenge=CUSTODY):
        return self.rec.readback(challenge,signature or self.request(challenge,ordinal,expected),
                                 paired or self.pair,None,ordinal,
                                 expected or self.export_sha,original_challenge)

    def restart(self):
        self.rec.close()
        self.rec=Recovery616(self.db,self.directory,CID,self.cust_key,
                             self.pubs,self.client_key.public_key())

    def test_01_signed_recovery_response(self):
        r=self.read()
        self.assertEqual(verify_response(r,RC1,self.export_sha,self.record["body"]["pair_tip"],
                         1,CID,self.cust_key.public_key(),self.cust_key.public_key()),
                         H(raw(r)))

    def test_02_exact_export_unchanged(self):
        before=export_path(self.directory,CID,1).read_bytes()
        self.read()
        self.assertEqual(before,export_path(self.directory,CID,1).read_bytes())

    def test_03_one_use_challenge_denied(self):
        self.read()
        with self.assertRaisesRegex(Hold,"already consumed"):self.read()

    def test_04_restart_replay_denied(self):
        self.read();self.restart()
        with self.assertRaisesRegex(Hold,"already consumed"):self.read()

    def test_05_next_challenge_after_restart_passes(self):
        self.read();self.restart()
        b=self.read(RC2)
        self.assertEqual(b["body"]["challenge"],RC2)

    def test_06_forged_client_key_denied(self):
        with self.assertRaisesRegex(Hold,"client"):
            self.read(signature=self.request(key=Ed25519PrivateKey.generate()))

    def test_07_changed_client_challenge_denied(self):
        with self.assertRaisesRegex(Hold,"client"):
            self.read(signature=self.request(RC2))

    def test_08_wrong_export_highwater_denied(self):
        bad="f"*64
        with self.assertRaisesRegex(Hold,"export hash differs"):
            self.read(expected=bad)

    def test_09_changed_source_pair_signature_denied(self):
        bad=copy.deepcopy(self.pair);bad["signatures"][W1]=""
        with self.assertRaises(Hold):self.read(paired=bad)

    def test_10_missing_export_denied(self):
        export_path(self.directory,CID,1).unlink()
        with self.assertRaisesRegex(Hold,"missing retained"):self.read()

    def test_11_replaced_export_denied(self):
        p=export_path(self.directory,CID,1)
        p.unlink();p.write_bytes(b'{"replacement":true}\n')
        with self.assertRaises(Hold):self.read()

    def test_12_symlink_export_denied(self):
        p=export_path(self.directory,CID,1)
        b=self.root/"copy";b.write_bytes(p.read_bytes())
        p.unlink();p.symlink_to(b)
        with self.assertRaisesRegex(Hold,"missing retained"):self.read()

    def test_13_wrong_original_custody_nonce_denied(self):
        with self.assertRaises(Hold):self.read(original_challenge=RC2)

    def test_14_wrong_ordinal_denied(self):
        with self.assertRaises(Hold):self.read(ordinal=2)

    def test_15_wrong_custodian_key_in_verifier_denied(self):
        r=self.read()
        with self.assertRaises(Hold):
            verify_response(r,RC1,self.export_sha,self.record["body"]["pair_tip"],
                            1,CID,Ed25519PrivateKey.generate().public_key(),
                            self.cust_key.public_key())

    def test_16_wrong_expected_source_tip_denied(self):
        r=self.read()
        with self.assertRaisesRegex(Hold,"highwater"):
            verify_response(r,RC1,self.export_sha,"f"*64,1,CID,
                            self.cust_key.public_key(),self.cust_key.public_key())

    def test_17_forged_response_signature_denied(self):
        r=self.read();bad=copy.deepcopy(r);bad["signature"]="AA=="
        with self.assertRaisesRegex(Hold,"signature"):
            verify_response(bad,RC1,self.export_sha,self.record["body"]["pair_tip"],
                            1,CID,self.cust_key.public_key(),self.cust_key.public_key())

    def test_18_reenrolled_client_after_restart_denied(self):
        self.rec.close();self.rec=None
        with self.assertRaisesRegex(Hold,"enrollment changed"):
            Recovery616(self.db,self.directory,CID,self.cust_key,
                        self.pubs,Ed25519PrivateKey.generate().public_key())
        self.rec=Recovery616(self.db,self.directory,CID,self.cust_key,
                             self.pubs,self.client_key.public_key())

    def test_19_invalid_nonce_denied_without_consumption(self):
        with self.assertRaisesRegex(Hold,"challenge"):
            self.read(challenge="small")
        self.assertEqual(self.rec.db.execute("SELECT count(*) FROM served").fetchone()[0],0)

    def test_20_failed_readback_does_not_consume_nonce(self):
        with self.assertRaises(Hold):self.read(expected="f"*64)
        self.assertEqual(self.rec.db.execute("SELECT count(*) FROM served").fetchone()[0],0)
        self.assertEqual(self.read()["body"]["challenge"],RC1)

if __name__=="__main__":
    unittest.main(verbosity=2)
