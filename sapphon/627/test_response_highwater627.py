"""SAPPHON-627: inherited 44 response tests + 18 signed-highwater adversarial tests.

All custody and trusted pins remain under one GitHub Actions operator; this
does not qualify externally operated retention or independent finality.
"""
import copy
import sqlite3
import shutil
from pathlib import Path
from contextlib import closing
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from test_frozen_response626 import Frozen626Tests
from custody_challenge625 import sign_request
from checkpoint619 import GENESIS
from dual_highwater614 import H,Hold,raw
from frozen_response626 import FrozenResponse626,response_path
from response_highwater627 import FrozenResponseHighwater627,checkpoint_path,original_response,read_highwater
from test_custody_challenge625 import WIT,Q1,Q2

class ResponseHighwater627Tests(Frozen626Tests):
    def setUp(self):
        super().setUp()
        self.highkey627=Ed25519PrivateKey.generate()
        self.retained627=self.root/"signed-response-highwater"
        self.retained627.mkdir()
        self.signed627=FrozenResponseHighwater627(
            self.retained627,"response-witness-627",self.highkey627,self.out,
            WIT,self.server.public_key(),self.client.public_key()
        )
    def first_checkpoint(self):
        receipt=self.deliver()["receipt"]
        cp=self.signed627.issue(1)["tip"]
        return receipt,cp
    def both_checkpoints(self):
        a,cp1=self.first_checkpoint()
        b=self.deliver(Q2,a)["receipt"]
        cp2=self.signed627.issue(2,cp1,H(raw(a)))["tip"]
        return a,b,cp1,cp2

    def test_45_first_signed_highwater_exact_original(self):
        a,cp=self.first_checkpoint()
        result=self.signed627.audit(1,cp,source_journal=self.svc)
        self.assertEqual(result["response_sha256"],H(raw(a)))
        self.assertEqual(result["status"],"EXACT_SIGNED_RESPONSE_HIGHWATER")

    def test_46_restarted_cross_session_readback(self):
        _,cp=self.first_checkpoint();self.restart626()
        reopened=FrozenResponseHighwater627(
            self.retained627,"response-witness-627",self.highkey627,self.out,
            WIT,self.server.public_key(),self.client.public_key())
        self.assertEqual(reopened.audit(1,cp,self.svc)["status"]
                         if False else reopened.audit(1,cp,source_journal=self.svc)["tip"],cp)

    def test_47_two_historical_checkpoints(self):
        a,b,cp1,cp2=self.both_checkpoints()
        result=self.signed627.audit(2,cp2,cp1,H(raw(a)),self.svc)
        self.assertEqual(result["response_sha256"],H(raw(b)))

    def test_48_current_checkpoint_rollback_denied(self):
        _,cp=self.first_checkpoint()
        with self.assertRaisesRegex(Hold,"current highwater rollback"):
            self.signed627.audit(1,"f"*64,source_journal=self.svc)

    def test_49_missing_response_export_denied(self):
        _,cp=self.first_checkpoint()
        response_path(self.out,1).unlink()
        with self.assertRaisesRegex(Hold,"original signed response export missing"):
            self.signed627.audit(1,cp,self.svc) if False else self.signed627.audit(1,cp,source_journal=self.svc)

    def test_50_substituted_response_export_denied(self):
        _,cp=self.first_checkpoint()
        p=response_path(self.out,1);p.unlink();p.write_bytes(b"substitution")
        with self.assertRaises(Hold):self.signed627.audit(1,cp)

    def test_51_symlinked_response_export_denied(self):
        _,cp=self.first_checkpoint()
        p=response_path(self.out,1);other=self.root/"outside627";other.write_bytes(p.read_bytes())
        p.unlink();p.symlink_to(other)
        with self.assertRaises(Hold):self.signed627.audit(1,cp)

    def test_52_missing_signed_checkpoint_denied(self):
        _,cp=self.first_checkpoint()
        checkpoint_path(self.retained627,self.signed627.identity,1).unlink()
        with self.assertRaisesRegex(Hold,"retained highwater missing"):
            self.signed627.audit(1,cp)

    def test_53_substituted_signed_checkpoint_denied(self):
        _,cp=self.first_checkpoint()
        p=checkpoint_path(self.retained627,self.signed627.identity,1)
        p.unlink();p.write_bytes(b"forged")
        with self.assertRaises(Hold):self.signed627.audit(1,cp)

    def test_54_symlinked_signed_checkpoint_denied(self):
        _,cp=self.first_checkpoint()
        p=checkpoint_path(self.retained627,self.signed627.identity,1)
        backup=self.root/"saved627";backup.write_bytes(p.read_bytes())
        p.unlink();p.symlink_to(backup)
        with self.assertRaises(Hold):self.signed627.audit(1,cp)

    def test_55_new_signing_key_denied(self):
        _,cp=self.first_checkpoint()
        imposter=FrozenResponseHighwater627(self.retained627,self.signed627.identity,
                    Ed25519PrivateKey.generate(),self.out,
                    WIT,self.server.public_key(),self.client.public_key())
        with self.assertRaises(Hold):imposter.audit(1,cp)

    def test_56_duplicate_checkpoint_ordinal_denied(self):
        self.first_checkpoint()
        with self.assertRaisesRegex(Hold,"already exists"):self.signed627.issue(1)

    def test_57_second_without_predecessor_pins_denied(self):
        a,cp=self.first_checkpoint()
        self.deliver(Q2,a)
        with self.assertRaisesRegex(Hold,"trusted previous"):
            self.signed627.issue(2)

    def test_58_wrong_predecessor_digest_denied(self):
        a,cp=self.first_checkpoint()
        self.deliver(Q2,a)
        with self.assertRaises(Hold):self.signed627.issue(2,"f"*64,H(raw(a)))

    def test_59_wrong_prior_signed_response_denied(self):
        a,cp=self.first_checkpoint()
        self.deliver(Q2,a)
        with self.assertRaises(Hold):self.signed627.issue(2,cp,"f"*64)

    def test_60_replaced_source_journal_denied(self):
        _,cp=self.first_checkpoint()
        self.svc.db.execute("DELETE FROM consumed")
        with self.assertRaisesRegex(Hold,"journal rollback"):
            self.signed627.audit(1,cp,source_journal=self.svc)

    def test_61_older_valid_source_snapshot_denied(self):
        a,cp1=self.first_checkpoint()
        old=self.root/"old627.db"
        with closing(sqlite3.connect(old)) as db:self.svc.db.backup(db)
        b=self.deliver(Q2,a)["receipt"]
        cp2=self.signed627.issue(2,cp1,H(raw(a)))["tip"]
        self.svc.close()
        shutil.copyfile(old,self.path)
        for ext in ("-wal","-shm"):
            side=Path(str(self.path)+ext)
            if side.exists():side.unlink()
        self.svc=FrozenResponse626(self.path,WIT,self.server,
                                   self.client.public_key(),self.high,self.out)
        with self.assertRaisesRegex(Hold,"journal rollback"):
            self.signed627.audit(2,cp2,cp1,H(raw(a)),self.svc)

    def test_62_independent_operator_stays_hold(self):
        _,cp=self.first_checkpoint()
        self.assertEqual(self.signed627.audit(1,cp)["independent_custody"],"HOLD")

def load_tests(loader,tests,pattern):
    return loader.loadTestsFromTestCase(ResponseHighwater627Tests)

if __name__=="__main__":
    import unittest
    unittest.main(verbosity=2)
