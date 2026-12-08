"""SAPPHON-622 adversarial signed recovery consumption tests.

All keys, databases, seal directories and trusted pins are held by one CI
operator. They do not demonstrate independent custody.
"""
import copy
import hashlib
import sqlite3
import shutil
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
from frozen_highwater621 import FrozenHighwater621,seal_path
from recovery_consumption622 import RecoveryConsumption622,signed_request,verify_ack,GENESIS

W1="witness-alpha-622";W2="witness-bravo-622"
PUB="publication-witness-622";CID="custodian-local-622"
SID="sealed-verifier-622"
SRC=hashlib.sha256(b"original-frozen-source-622").hexdigest()
A="original-challenge-62201";B="original-challenge-62202"
CA="custody-challenge-62201";CB="custody-challenge-62202"
N1="recovery-challenge-62201";N2="recovery-challenge-62202"
N3="recovery-challenge-62203"

class Recovery622Tests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name)
        self.keys={W1:Ed25519PrivateKey.generate(),W2:Ed25519PrivateKey.generate()}
        self.public=enroll(self.keys)
        self.origin=DualWitnessJournal(self.root/"origin.db",self.keys)
        self.addCleanup(self.origin.close)
        self.custkey=Ed25519PrivateKey.generate()
        self.exports=self.root/"exports";self.exports.mkdir()
        self.cust=Custodian618(self.root/"cust.db",self.exports,CID,self.custkey,self.public)
        self.addCleanup(self.cust.close)
        self.pubkey=Ed25519PrivateKey.generate()
        self.published=self.root/"published";self.published.mkdir()
        self.publisher=PublicationCheckpoint619(self.published,PUB,self.pubkey,CID,
                          self.exports,self.custkey.public_key(),self.public)
        self.ver=VerifierHighwater620(self.root/"ver.db",PUB,self.pubkey.public_key())
        self.addCleanup(self.ver.close)
        self.sealkey=Ed25519PrivateKey.generate()
        self.seals=self.root/"seals";self.seals.mkdir()
        self.frozen=FrozenHighwater621(self.seals,SID,self.sealkey)
        self.server=Ed25519PrivateKey.generate()
        self.client=Ed25519PrivateKey.generate()
        self.recpath=self.root/"recovery.db"
        self.rec=RecoveryConsumption622(self.recpath,self.server,self.client.public_key(),
                                        SID,self.sealkey.public_key())
        self.addCleanup(lambda:self.rec.close() if self.rec else None)
        self.a=self.origin.admit(A,SRC,None)
        self.cust.admit618(self.a,None,CA)
        self.export1=export_path(self.exports,CID,1).read_bytes()
        _,self.ptip1=self.publisher.issue(self.a,None,CA)
        self.ver.admit(self.published,self.a,self.export1,None)
        self.seal1=self.frozen.issue(self.ver)["tip"]

    def consume(self,challenge=N1,prior=None,pin=None,key=None,signature=None,
                verifier_tip=None,ordinal=1):
        seal=pin or self.seal1
        prev=GENESIS if prior is None else H(raw(prior))
        client_sig=signature if signature is not None else signed_request(key or self.client,
                                                             challenge,seal,prev)
        return self.rec.consume(self.ver,self.frozen,self.seals,ordinal,
                                verifier_tip or self.ptip1,seal,challenge,client_sig,prior)

    def restart(self):
        self.rec.close()
        self.rec=RecoveryConsumption622(self.recpath,self.server,
                    self.client.public_key(),SID,self.sealkey.public_key())

    def test_01_signed_genesis_recovery_ack(self):
        result=self.consume()
        self.assertEqual(result["receipt"]["body"]["previous_ack"],GENESIS)
        self.assertEqual(result["tip"],verify_ack(result["receipt"],self.server.public_key(),
                         self.client.public_key(),SID,1,GENESIS,self.seal1))

    def test_02_second_challenge_exact_predecessor(self):
        a=self.consume()["receipt"]
        b=self.consume(N2,a)
        self.assertEqual(b["receipt"]["body"]["previous_ack"],H(raw(a)))
        self.assertEqual(b["receipt"]["body"]["ordinal"],2)

    def test_03_restart_accepts_trusted_ack(self):
        a=self.consume()["receipt"];self.restart()
        self.assertEqual(self.consume(N2,a)["receipt"]["body"]["ordinal"],2)

    def test_04_replayed_consumed_challenge_denied(self):
        a=self.consume()["receipt"]
        with self.assertRaises(Hold):self.consume(N1,a)

    def test_05_old_valid_snapshot_denied_against_new_ack(self):
        a=self.consume()["receipt"]
        backup=self.root/"old.db"
        with closing(sqlite3.connect(backup)) as conn:self.rec.db.backup(conn)
        b=self.consume(N2,a)["receipt"]
        self.rec.close();self.rec=None
        shutil.copyfile(backup,self.recpath)
        for suffix in ("-wal","-shm"):
            s=Path(str(self.recpath)+suffix)
            if s.exists():s.unlink()
        self.rec=RecoveryConsumption622(self.recpath,self.server,
                           self.client.public_key(),SID,self.sealkey.public_key())
        with self.assertRaisesRegex(Hold,"rollback"):
            self.consume(N3,b)

    def test_06_missing_trusted_ack_denied_after_first(self):
        self.consume()
        with self.assertRaisesRegex(Hold,"required"):self.consume(N2)

    def test_07_forged_trusted_prior_denied(self):
        a=self.consume()["receipt"]
        bad=copy.deepcopy(a);bad["signature"]="AA=="
        with self.assertRaisesRegex(Hold,"signature"):self.consume(N2,bad)

    def test_08_tampered_ack_ordinal_denied(self):
        a=self.consume()["receipt"]
        bad=copy.deepcopy(a);bad["body"]["ordinal"]=99
        with self.assertRaises(Hold):self.consume(N2,bad)

    def test_09_invalid_client_signature_denied(self):
        with self.assertRaisesRegex(Hold,"challenge invalid"):
            self.consume(key=Ed25519PrivateKey.generate())

    def test_10_wrong_current_seal_pin_denied(self):
        with self.assertRaisesRegex(Hold,"rolled back"):
            self.consume(pin="f"*64)

    def test_11_wrong_verifier_tip_denied(self):
        with self.assertRaisesRegex(Hold,"rolled back"):
            self.consume(verifier_tip="f"*64)

    def test_12_missing_seal_file_denied(self):
        seal_path(self.seals,SID,1).unlink()
        with self.assertRaisesRegex(Hold,"missing immutable"):
            self.consume()

    def test_13_substituted_seal_file_denied(self):
        f=seal_path(self.seals,SID,1)
        f.unlink();f.write_bytes(b"forged\n")
        with self.assertRaises(Hold):self.consume()

    def test_14_failed_prevalidation_no_consumption(self):
        with self.assertRaises(Hold):self.consume(pin="f"*64)
        self.assertIsNone(self.rec.latest())
        self.assertEqual(self.consume()["receipt"]["body"]["ordinal"],1)

    def test_15_missing_journal_detected_against_ack(self):
        a=self.consume()["receipt"]
        self.rec.close();self.rec=None
        self.recpath.unlink()
        for suffix in ("-wal","-shm"):
            s=Path(str(self.recpath)+suffix)
            if s.exists():s.unlink()
        self.rec=RecoveryConsumption622(self.recpath,self.server,
                           self.client.public_key(),SID,self.sealkey.public_key())
        with self.assertRaisesRegex(Hold,"rollback"):
            self.consume(N2,a)

    def test_16_changed_server_enrollment_after_restart_denied(self):
        self.consume();self.rec.close();self.rec=None
        with self.assertRaisesRegex(Hold,"enrollment changed"):
            RecoveryConsumption622(self.recpath,Ed25519PrivateKey.generate(),
                            self.client.public_key(),SID,self.sealkey.public_key())
        self.rec=RecoveryConsumption622(self.recpath,self.server,
                            self.client.public_key(),SID,self.sealkey.public_key())

    def test_17_substituted_client_enrollment_denied(self):
        self.consume();self.rec.close();self.rec=None
        with self.assertRaisesRegex(Hold,"enrollment changed"):
            RecoveryConsumption622(self.recpath,self.server,
                          Ed25519PrivateKey.generate().public_key(),SID,self.sealkey.public_key())
        self.rec=RecoveryConsumption622(self.recpath,self.server,
                            self.client.public_key(),SID,self.sealkey.public_key())

    def test_18_tampered_retained_ack_bytes_denied(self):
        self.consume()
        self.rec.db.execute("UPDATE consumed SET acknowledgment=?",(b"{}",))
        with self.assertRaisesRegex(Hold,"altered"):
            self.consume(N2)

    def test_19_tampered_retained_ack_digest_denied(self):
        self.consume()
        self.rec.db.execute("UPDATE consumed SET ack_sha=?",("f"*64,))
        with self.assertRaisesRegex(Hold,"altered"):
            self.consume(N2)

    def test_20_wrong_source_seal_ordinal_denied(self):
        with self.assertRaises(Hold):self.consume(ordinal=2)

    def test_21_acknowledgment_replaced_signature_denied(self):
        a=self.consume()["receipt"];bad=copy.deepcopy(a)
        bad["signature"]="AA=="
        with self.assertRaisesRegex(Hold,"signature"):
            verify_ack(bad,self.server.public_key(),self.client.public_key(),SID)

    def test_22_restarted_second_ack_exact_identity(self):
        a=self.consume()["receipt"];b=self.consume(N2,a)
        self.restart()
        self.assertEqual(self.rec.latest()[1],b["tip"])

if __name__=="__main__":
    unittest.main(verbosity=2)
