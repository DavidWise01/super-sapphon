"""SAPPHON-625 — 24 signed 624 checkpoint challenge and replay tests.

CI-owned keys and retained pins are not independent external custody.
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
from frozen_highwater621 import FrozenHighwater621
from recovery_consumption622 import signed_request,GENESIS
from frozen_ack623 import FrozenAcknowledgment623,ack_path
from ack_highwater624 import AckHighwater624,checkpoint_path
from custody_challenge625 import CustodyChallenge625,sign_request,verify_response

W1="witness-alpha-625";W2="witness-bravo-625"
PUB="publication-witness-625";CID="custodian-local-625";SID="sealed-verifier-625"
HID="ack-highwater-625";WIT="challenge-witness-625"
SRC=hashlib.sha256(b"original-source-625").hexdigest()
O="original-challenge-62501";C="custody-challenge-62501"
N1="recovery-challenge-62501";N2="recovery-challenge-62502"
Q1="custody-readback-challenge-62501"
Q2="custody-readback-challenge-62502"
Q3="custody-readback-challenge-62503"

class Challenge625Tests(unittest.TestCase):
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
        sealdir=self.root/"seals";sealdir.mkdir()
        frozen=FrozenHighwater621(sealdir,SID,sealkey)
        seal=frozen.issue(self.ver)["tip"]
        server=Ed25519PrivateKey.generate()
        client=Ed25519PrivateKey.generate()
        db=self.root/"recovery.db"
        acks=self.root/"acks";acks.mkdir()
        self.service=FrozenAcknowledgment623(db,server,client.public_key(),SID,sealkey.public_key(),acks)
        self.addCleanup(self.service.close)
        sig=signed_request(client,N1,seal,GENESIS)
        a=self.service.consume623(self.ver,frozen,sealdir,1,ptip,seal,N1,sig,None)["receipt"]
        self.a=a;self.ackkey=client
        self.highkey=Ed25519PrivateKey.generate()
        self.retained=self.root/"highwater";self.retained.mkdir()
        self.high=AckHighwater624(self.retained,HID,self.highkey,acks,server.public_key(),
                                  client.public_key(),SID)
        self.tip1=self.high.issue(1)["tip"]
        self.client=Ed25519PrivateKey.generate()
        self.server=Ed25519PrivateKey.generate()
        self.path=self.root/"challenge.db"
        self.svc=CustodyChallenge625(self.path,WIT,self.server,self.client.public_key(),self.high)
        self.addCleanup(lambda:self.svc.close() if self.svc else None)

    def ask(self,nonce=Q1,prior=None,tip=None,signature=None,ordinal=1,source=None):
        c=tip or self.tip1
        previous=GENESIS if prior is None else H(raw(prior))
        sig=signature if signature is not None else sign_request(self.client,nonce,ordinal,c,previous)
        return self.svc.respond(nonce,ordinal,c,sig,prior,
                                original_journal=self.service if source is None else source)

    def restart(self):
        self.svc.close()
        self.svc=CustodyChallenge625(self.path,WIT,self.server,self.client.public_key(),self.high)

    def second_highwater(self):
        sig=signed_request(self.ackkey,N2,self.service.latest()[2]["body"]["seal_sha256"],H(raw(self.a)))
        b=self.service.consume623(self.ver,self.service_seal() if False else self._frozen(),
                  self._seal_directory(),1,self.ver.tip()[1],
                  self.service.latest()[2]["body"]["seal_sha256"],N2,sig,self.a)["receipt"]
        tip2=self.high.issue(2,self.tip1,H(raw(self.a)))["tip"]
        return b,tip2

    def _seal_directory(self):return self.root/"seals"
    def _frozen(self):
        # signer identity need not be the signing key for audits, but constructing
        # this fixture uses public-only holder with the original private key.
        return self._seal_ref

    def test_01_genesis_signed_response(self):
        r=self.ask()
        self.assertEqual(r["status"],"LOCAL_SIGNED_ONE_USE_RESPONSE")
        self.assertEqual(r["receipt"]["body"]["checkpoint"],self.tip1)
        self.assertEqual(verify_response(r["receipt"],self.server.public_key(),
                  self.client.public_key(),WIT,Q1,1,self.tip1,GENESIS),r["tip"])

    def test_02_second_nonce_same_current_highwater(self):
        a=self.ask()["receipt"];b=self.ask(Q2,a)
        self.assertEqual(b["receipt"]["body"]["previous_response"],H(raw(a)))
        self.assertEqual(b["receipt"]["body"]["response_sequence"],2)

    def test_03_restart_accepts_trusted_prior(self):
        a=self.ask()["receipt"];self.restart()
        self.assertEqual(self.ask(Q2,a)["receipt"]["body"]["response_sequence"],2)

    def test_04_replay_nonce_denied(self):
        a=self.ask()["receipt"]
        with self.assertRaisesRegex(Hold,"replay"):self.ask(Q1,a)

    def test_05_missing_prior_denied(self):
        self.ask()
        with self.assertRaisesRegex(Hold,"required"):self.ask(Q2)

    def test_06_forged_prior_denied(self):
        a=self.ask()["receipt"];bad=copy.deepcopy(a);bad["signature"]="AA=="
        with self.assertRaisesRegex(Hold,"signature"):self.ask(Q2,bad)

    def test_07_wrong_client_key_denied(self):
        sig=sign_request(Ed25519PrivateKey.generate(),Q1,1,self.tip1)
        with self.assertRaisesRegex(Hold,"client challenge"):
            self.ask(signature=sig)

    def test_08_wrong_request_nonce_denied(self):
        sig=sign_request(self.client,Q2,1,self.tip1)
        with self.assertRaisesRegex(Hold,"client challenge"):
            self.ask(signature=sig)

    def test_09_wrong_source_pin_denied(self):
        with self.assertRaises(Hold):self.ask(tip="f"*64)

    def test_10_wrong_source_ordinal_denied(self):
        with self.assertRaises(Hold):self.ask(ordinal=2)

    def test_11_wrong_signed_original_export_denied(self):
        ack_path(self.high.original_folder,1).unlink()
        with self.assertRaises(Hold):self.ask()

    def test_12_missing_retained_highwater_denied(self):
        checkpoint_path(self.retained,HID,1).unlink()
        with self.assertRaises(Hold):self.ask()

    def test_13_forged_retained_highwater_denied(self):
        p=checkpoint_path(self.retained,HID,1)
        p.unlink();p.write_bytes(b"forgery")
        with self.assertRaises(Hold):self.ask()

    def test_14_missing_source_journal_row_denied(self):
        self.service.db.execute("DELETE FROM consumed")
        with self.assertRaises(Hold):self.ask()

    def test_15_failed_validation_no_nonce_consumed(self):
        with self.assertRaises(Hold):self.ask(tip="f"*64)
        self.assertIsNone(self.svc.latest())
        self.assertEqual(self.ask()["receipt"]["body"]["response_sequence"],1)

    def test_16_changed_local_ack_bytes_denied(self):
        self.ask()
        self.svc.db.execute("UPDATE consumed SET receipt=?",(b"{}",))
        with self.assertRaises(Hold):self.ask(Q2)

    def test_17_changed_local_digest_denied(self):
        self.ask()
        self.svc.db.execute("UPDATE consumed SET digest=?",("f"*64,))
        with self.assertRaises(Hold):self.ask(Q2)

    def test_18_changed_enrolled_client_denied(self):
        self.ask();self.svc.close();self.svc=None
        with self.assertRaisesRegex(Hold,"enrollment"):
            CustodyChallenge625(self.path,WIT,self.server,Ed25519PrivateKey.generate().public_key(),self.high)
        self.svc=CustodyChallenge625(self.path,WIT,self.server,self.client.public_key(),self.high)

    def test_19_changed_enrolled_server_denied(self):
        self.ask();self.svc.close();self.svc=None
        with self.assertRaisesRegex(Hold,"enrollment"):
            CustodyChallenge625(self.path,WIT,Ed25519PrivateKey.generate(),self.client.public_key(),self.high)
        self.svc=CustodyChallenge625(self.path,WIT,self.server,self.client.public_key(),self.high)

    def test_20_old_valid_database_snapshot_denied(self):
        a=self.ask()["receipt"]
        backup=self.root/"old.db"
        with closing(sqlite3.connect(backup)) as conn:self.svc.db.backup(conn)
        b=self.ask(Q2,a)["receipt"]
        self.svc.close();self.svc=None
        shutil.copyfile(backup,self.path)
        for suffix in ("-wal","-shm"):
            p=Path(str(self.path)+suffix)
            if p.exists():p.unlink()
        self.svc=CustodyChallenge625(self.path,WIT,self.server,self.client.public_key(),self.high)
        with self.assertRaisesRegex(Hold,"rolled back"):
            self.ask(Q3,b)

    def test_21_deleted_database_denied_with_signed_prior(self):
        a=self.ask()["receipt"]
        self.svc.close();self.svc=None
        self.path.unlink()
        for suffix in ("-wal","-shm"):
            p=Path(str(self.path)+suffix)
            if p.exists():p.unlink()
        self.svc=CustodyChallenge625(self.path,WIT,self.server,self.client.public_key(),self.high)
        with self.assertRaisesRegex(Hold,"rolled back"):
            self.ask(Q2,a)

    def test_22_signed_response_substitution_denied(self):
        a=self.ask()["receipt"];bad=copy.deepcopy(a)
        bad["body"]["checkpoint"]="a"*64
        with self.assertRaises(Hold):
            verify_response(bad,self.server.public_key(),self.client.public_key(),WIT)

    def test_23_cross_session_original_replay_still_rejected(self):
        a=self.ask()["receipt"];self.restart()
        with self.assertRaisesRegex(Hold,"replay"):self.ask(Q1,a)

    def test_24_status_preserves_independent_custody_hold(self):
        self.assertEqual(self.ask()["independent_custody"],"HOLD")

if __name__=="__main__":unittest.main(verbosity=2)
