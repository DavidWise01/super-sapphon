"""SAPPHON-630: inherited 104 verifier challenge/export tests + 18 signed-highwater adversarial tests.

All custody and trusted pins remain under one GitHub Actions operator; this
does not qualify externally operated retention or independent finality.
"""
import copy
import sqlite3
import shutil
from pathlib import Path
from contextlib import closing
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from test_frozen_verifier_ack629 import FrozenVerifier629Tests
from custody_challenge625 import sign_request
from checkpoint619 import GENESIS
from dual_highwater614 import H,Hold,raw
from frozen_verifier_ack629 import FrozenVerifierAck629,ack_path629
from verifier_ack_highwater630 import FrozenVerifierHighwater630,checkpoint_path,original_verifier_ack,read_highwater
from test_verifier_challenge628 import C1,C2,C3

class VerifierAckHighwater630Tests(FrozenVerifier629Tests):
    def setUp(self):
        super().setUp()
        self.highkey630=Ed25519PrivateKey.generate()
        self.retained630=self.root/"signed-verifier-ack-highwater"
        self.retained630.mkdir()
        self.signed630=FrozenVerifierHighwater630(
            self.retained630,"verifier-ack-witness-630",self.highkey630,self.export629,
            "retained-verifier-628",self.verifier_key628.public_key(),self.client_key628.public_key()
        )
    def first_checkpoint630(self):
        # Establish the authentic inherited 627 pin before SAPPHON-629 admission.
        self.ready()
        receipt=self.deliver629()["receipt"]
        cp=self.signed630.issue(1)["tip"]
        return receipt,cp
    def both_checkpoints630(self):
        a,cp1=self.first_checkpoint630()
        b=self.deliver629(C2,a)["receipt"]
        cp2=self.signed630.issue(2,cp1,H(raw(a)))["tip"]
        return a,b,cp1,cp2

    def test_105_first_signed_highwater_exact_original(self):
        a,cp=self.first_checkpoint630()
        result=self.signed630.audit(1,cp,source_journal=self.f629)
        self.assertEqual(result["ack_sha256"],H(raw(a)))
        self.assertEqual(result["status"],"EXACT_SIGNED_RESPONSE_HIGHWATER")

    def test_106_restarted_cross_session_readback(self):
        _,cp=self.first_checkpoint630();self.restart629()
        reopened=FrozenVerifierHighwater630(
            self.retained630,"verifier-ack-witness-630",self.highkey630,self.export629,
            "retained-verifier-628",self.verifier_key628.public_key(),self.client_key628.public_key())
        self.assertEqual(reopened.audit(1,cp,source_journal=self.f629)["tip"],cp)

    def test_107_two_historical_checkpoints(self):
        a,b,cp1,cp2=self.both_checkpoints630()
        result=self.signed630.audit(2,cp2,cp1,H(raw(a)),self.f629)
        self.assertEqual(result["ack_sha256"],H(raw(b)))

    def test_108_current_checkpoint_rollback_denied(self):
        _,cp=self.first_checkpoint630()
        with self.assertRaisesRegex(Hold,"current highwater rollback"):
            self.signed630.audit(1,"f"*64,source_journal=self.f629)

    def test_109_missing_response_export_denied(self):
        _,cp=self.first_checkpoint630()
        ack_path629(self.export629,1).unlink()
        with self.assertRaisesRegex(Hold,"original signed verifier acknowledgment export missing"):
            self.signed630.audit(1,cp,source_journal=self.f629)

    def test_110_substituted_response_export_denied(self):
        _,cp=self.first_checkpoint630()
        p=ack_path629(self.export629,1);p.unlink();p.write_bytes(b"substitution")
        with self.assertRaises(Hold):self.signed630.audit(1,cp)

    def test_111_symlinked_response_export_denied(self):
        _,cp=self.first_checkpoint630()
        p=ack_path629(self.export629,1);other=self.root/"outside627";other.write_bytes(p.read_bytes())
        p.unlink();p.symlink_to(other)
        with self.assertRaises(Hold):self.signed630.audit(1,cp)

    def test_112_missing_signed_checkpoint_denied(self):
        _,cp=self.first_checkpoint630()
        checkpoint_path(self.retained630,self.signed630.identity,1).unlink()
        with self.assertRaisesRegex(Hold,"retained highwater missing"):
            self.signed630.audit(1,cp)

    def test_113_substituted_signed_checkpoint_denied(self):
        _,cp=self.first_checkpoint630()
        p=checkpoint_path(self.retained630,self.signed630.identity,1)
        p.unlink();p.write_bytes(b"forged")
        with self.assertRaises(Hold):self.signed630.audit(1,cp)

    def test_114_symlinked_signed_checkpoint_denied(self):
        _,cp=self.first_checkpoint630()
        p=checkpoint_path(self.retained630,self.signed630.identity,1)
        backup=self.root/"saved627";backup.write_bytes(p.read_bytes())
        p.unlink();p.symlink_to(backup)
        with self.assertRaises(Hold):self.signed630.audit(1,cp)

    def test_115_new_signing_key_denied(self):
        _,cp=self.first_checkpoint630()
        imposter=FrozenVerifierHighwater630(self.retained630,self.signed630.identity,
                    Ed25519PrivateKey.generate(),self.export629,
                    "retained-verifier-628",self.verifier_key628.public_key(),self.client_key628.public_key())
        with self.assertRaises(Hold):imposter.audit(1,cp)

    def test_116_duplicate_checkpoint_ordinal_denied(self):
        self.first_checkpoint630()
        with self.assertRaisesRegex(Hold,"already exists"):self.signed630.issue(1)

    def test_117_second_without_predecessor_pins_denied(self):
        a,cp=self.first_checkpoint630()
        self.deliver629(C2,a)
        with self.assertRaisesRegex(Hold,"trusted previous"):
            self.signed630.issue(2)

    def test_118_wrong_predecessor_digest_denied(self):
        a,cp=self.first_checkpoint630()
        self.deliver629(C2,a)
        with self.assertRaises(Hold):self.signed630.issue(2,"f"*64,H(raw(a)))

    def test_119_wrong_prior_signed_response_denied(self):
        a,cp=self.first_checkpoint630()
        self.deliver629(C2,a)
        with self.assertRaises(Hold):self.signed630.issue(2,cp,"f"*64)

    def test_120_replaced_source_journal_denied(self):
        _,cp=self.first_checkpoint630()
        self.f629.db.execute("DELETE FROM consumed")
        with self.assertRaisesRegex(Hold,"journal rollback"):
            self.signed630.audit(1,cp,source_journal=self.f629)

    def test_121_older_valid_source_snapshot_denied(self):
        a,cp1=self.first_checkpoint630()
        old=self.root/"old630.db"
        with closing(sqlite3.connect(old)) as db:self.f629.db.backup(db)
        b=self.deliver629(C2,a)["receipt"]
        cp2=self.signed630.issue(2,cp1,H(raw(a)))["tip"]
        self.f629.close();self.f629=None
        self.v628.close();self.v628=None
        shutil.copyfile(old,self.verifier_db628)
        for ext in ("-wal","-shm"):
            side=Path(str(self.verifier_db628)+ext)
            if side.exists():side.unlink()
        self.f629=FrozenVerifierAck629(self.verifier_db628,"retained-verifier-628",self.verifier_key628,
                                   self.client_key628.public_key(),self.signed627,self.export629)
        with self.assertRaisesRegex(Hold,"journal rollback"):
            self.signed630.audit(2,cp2,cp1,H(raw(a)),self.f629)

    def test_122_independent_operator_stays_hold(self):
        _,cp=self.first_checkpoint630()
        self.assertEqual(self.signed630.audit(1,cp)["independent_custody"],"HOLD")

def load_tests(loader,tests,pattern):
    return loader.loadTestsFromTestCase(VerifierAckHighwater630Tests)

if __name__=="__main__":
    import unittest
    unittest.main(verbosity=2)
