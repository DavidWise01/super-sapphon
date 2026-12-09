"""SAPPHON-633: inherited 160 custody challenge/export tests + 18 signed-highwater adversarial tests.

All custody and trusted pins remain under one GitHub Actions operator; this
does not qualify externally operated retention or independent finality.
"""
import copy
import sqlite3
import shutil
from pathlib import Path
from contextlib import closing
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from test_frozen_custody_response632 import FrozenCustody632Tests
from custody_challenge625 import sign_request
from checkpoint619 import GENESIS
from dual_highwater614 import H,Hold,raw
from frozen_custody_response632 import FrozenCustodyResponse632,response_path632
from custody_response_highwater633 import FrozenCustodyHighwater633,checkpoint_path,original_custody_response,read_highwater
from test_custody_challenge631 import Q1,Q2,Q3

class CustodyResponseHighwater633Tests(FrozenCustody632Tests):
    def setUp(self):
        super().setUp()
        self.highkey633=Ed25519PrivateKey.generate()
        self.retained633=self.root/"signed-custody-response-highwater"
        self.retained633.mkdir()
        self.signed633=FrozenCustodyHighwater633(
            self.retained633,"custody-response-witness-633",self.highkey633,self.export632,
            "verifier-custody-631",self.server631.public_key(),self.client631.public_key()
        )
    def first_checkpoint633(self):
        # Establish the authentic inherited 627 pin before SAPPHON-632 admission.
        self.ready631()
        receipt=self.deliver632()["receipt"]
        cp=self.signed633.issue(1)["tip"]
        return receipt,cp
    def both_checkpoints633(self):
        a,cp1=self.first_checkpoint633()
        b=self.deliver632(Q2,a)["receipt"]
        cp2=self.signed633.issue(2,cp1,H(raw(a)))["tip"]
        return a,b,cp1,cp2

    def test_161_first_signed_highwater_exact_original(self):
        a,cp=self.first_checkpoint633()
        result=self.signed633.audit(1,cp,source_journal=self.f632)
        self.assertEqual(result["ack_sha256"],H(raw(a)))
        self.assertEqual(result["status"],"EXACT_SIGNED_RESPONSE_HIGHWATER")

    def test_162_restarted_cross_session_readback(self):
        _,cp=self.first_checkpoint633();self.restart632()
        reopened=FrozenCustodyHighwater633(
            self.retained633,"custody-response-witness-633",self.highkey633,self.export632,
            "verifier-custody-631",self.server631.public_key(),self.client631.public_key())
        self.assertEqual(reopened.audit(1,cp,source_journal=self.f632)["tip"],cp)

    def test_163_two_historical_checkpoints(self):
        a,b,cp1,cp2=self.both_checkpoints633()
        result=self.signed633.audit(2,cp2,cp1,H(raw(a)),self.f632)
        self.assertEqual(result["ack_sha256"],H(raw(b)))

    def test_164_current_checkpoint_rollback_denied(self):
        _,cp=self.first_checkpoint633()
        with self.assertRaisesRegex(Hold,"current highwater rollback"):
            self.signed633.audit(1,"f"*64,source_journal=self.f632)

    def test_165_missing_response_export_denied(self):
        _,cp=self.first_checkpoint633()
        response_path632(self.export632,1).unlink()
        with self.assertRaisesRegex(Hold,"original signed custody response export missing"):
            self.signed633.audit(1,cp,source_journal=self.f632)

    def test_166_substituted_response_export_denied(self):
        _,cp=self.first_checkpoint633()
        p=response_path632(self.export632,1);p.unlink();p.write_bytes(b"substitution")
        with self.assertRaises(Hold):self.signed633.audit(1,cp)

    def test_167_symlinked_response_export_denied(self):
        _,cp=self.first_checkpoint633()
        p=response_path632(self.export632,1);other=self.root/"outside627";other.write_bytes(p.read_bytes())
        p.unlink();p.symlink_to(other)
        with self.assertRaises(Hold):self.signed633.audit(1,cp)

    def test_168_missing_signed_checkpoint_denied(self):
        _,cp=self.first_checkpoint633()
        checkpoint_path(self.retained633,self.signed633.identity,1).unlink()
        with self.assertRaisesRegex(Hold,"retained highwater missing"):
            self.signed633.audit(1,cp)

    def test_169_substituted_signed_checkpoint_denied(self):
        _,cp=self.first_checkpoint633()
        p=checkpoint_path(self.retained633,self.signed633.identity,1)
        p.unlink();p.write_bytes(b"forged")
        with self.assertRaises(Hold):self.signed633.audit(1,cp)

    def test_170_symlinked_signed_checkpoint_denied(self):
        _,cp=self.first_checkpoint633()
        p=checkpoint_path(self.retained633,self.signed633.identity,1)
        backup=self.root/"saved627";backup.write_bytes(p.read_bytes())
        p.unlink();p.symlink_to(backup)
        with self.assertRaises(Hold):self.signed633.audit(1,cp)

    def test_171_new_signing_key_denied(self):
        _,cp=self.first_checkpoint633()
        imposter=FrozenCustodyHighwater633(self.retained633,self.signed633.identity,
                    Ed25519PrivateKey.generate(),self.export632,
                    "verifier-custody-631",self.server631.public_key(),self.client631.public_key())
        with self.assertRaises(Hold):imposter.audit(1,cp)

    def test_172_duplicate_checkpoint_ordinal_denied(self):
        self.first_checkpoint633()
        with self.assertRaisesRegex(Hold,"already exists"):self.signed633.issue(1)

    def test_173_second_without_predecessor_pins_denied(self):
        a,cp=self.first_checkpoint633()
        self.deliver632(Q2,a)
        with self.assertRaisesRegex(Hold,"trusted previous"):
            self.signed633.issue(2)

    def test_174_wrong_predecessor_digest_denied(self):
        a,cp=self.first_checkpoint633()
        self.deliver632(Q2,a)
        with self.assertRaises(Hold):self.signed633.issue(2,"f"*64,H(raw(a)))

    def test_175_wrong_prior_signed_response_denied(self):
        a,cp=self.first_checkpoint633()
        self.deliver632(Q2,a)
        with self.assertRaises(Hold):self.signed633.issue(2,cp,"f"*64)

    def test_176_replaced_source_journal_denied(self):
        _,cp=self.first_checkpoint633()
        self.f632.db.execute("DELETE FROM consumed")
        with self.assertRaisesRegex(Hold,"journal rollback"):
            self.signed633.audit(1,cp,source_journal=self.f632)

    def test_177_older_valid_source_snapshot_denied(self):
        a,cp1=self.first_checkpoint633()
        old=self.root/"old633.db"
        with closing(sqlite3.connect(old)) as db:self.f632.db.backup(db)
        b=self.deliver632(Q2,a)["receipt"]
        cp2=self.signed633.issue(2,cp1,H(raw(a)))["tip"]
        self.f632.close();self.f632=None
        self.service631.close();self.service631=None
        shutil.copyfile(old,self.db631)
        for ext in ("-wal","-shm"):
            side=Path(str(self.db631)+ext)
            if side.exists():side.unlink()
        self.f632=FrozenCustodyResponse632(self.db631,"verifier-custody-631",self.server631,
                                   self.client631.public_key(),self.signed630,self.export632)
        with self.assertRaisesRegex(Hold,"journal rollback"):
            self.signed633.audit(2,cp2,cp1,H(raw(a)),self.f632)

    def test_178_independent_operator_stays_hold(self):
        _,cp=self.first_checkpoint633()
        self.assertEqual(self.signed633.audit(1,cp)["independent_custody"],"HOLD")

def load_tests(loader,tests,pattern):
    return loader.loadTestsFromTestCase(CustodyResponseHighwater633Tests)

if __name__=="__main__":
    import unittest
    unittest.main(verbosity=2)
