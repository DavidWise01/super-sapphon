"""SAPPHON-631: 122 inherited historical controls + 18 strict highwater challenge cases.

One CI administrator owns all keys, journals and retained pins. Independent
external finality remains HOLD even when this local suite passes.
"""
import copy
import sqlite3
import shutil
from contextlib import closing
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from test_verifier_ack_highwater630 import VerifierAckHighwater630Tests
from test_verifier_challenge628 import C1,C2,C3
from verifier_ack_highwater630 import checkpoint_path
from custody_challenge631 import CustodyChallenge631,sign_request,verify_response
from dual_highwater614 import H,Hold,raw
from checkpoint619 import GENESIS

Q1="verifier-custody-challenge-63101"
Q2="verifier-custody-challenge-63102"
Q3="verifier-custody-challenge-63103"

class Custody631Tests(VerifierAckHighwater630Tests):
    def setUp(self):
        super().setUp()
        self.client631=Ed25519PrivateKey.generate()
        self.server631=Ed25519PrivateKey.generate()
        self.db631=self.root/"verifier631.db"
        self.service631=CustodyChallenge631(self.db631,"verifier-custody-631",
                   self.server631,self.client631.public_key(),self.signed630)
        self.addCleanup(lambda:self.service631.close() if self.service631 is not None else None)

    def restart631(self):
        if self.service631 is not None:self.service631.close()
        self.service631=CustodyChallenge631(self.db631,"verifier-custody-631",
                   self.server631,self.client631.public_key(),self.signed630)

    def ready631(self):
        original,self.current630=self.first_checkpoint630()
        return original,self.current630

    def ask631(self,nonce=Q1,prior=None,tip=None,sequence=1,prior_cp=None,
               prior_original=None,signature=None,source=True):
        current=tip if tip is not None else self.current630
        old=GENESIS if prior is None else H(raw(prior))
        sig=signature if signature is not None else sign_request(self.client631,nonce,sequence,current,old)
        return self.service631.respond(nonce,sequence,current,sig,prior,
                prior_cp,prior_original,self.f629 if source else None)

    def test_123_exact_signed_genesis(self):
        _,tip=self.ready631()
        got=self.ask631()
        self.assertEqual(got["receipt"]["body"]["checkpoint"],tip)
        self.assertEqual(got["tip"],verify_response(got["receipt"],self.server631.public_key(),
                        self.client631.public_key(),"verifier-custody-631"))

    def test_124_historical_second_nonce(self):
        self.ready631();a=self.ask631()["receipt"];b=self.ask631(Q2,a)["receipt"]
        self.assertEqual(b["body"]["previous_response"],H(raw(a)))
        self.assertEqual(b["body"]["response_sequence"],2)

    def test_125_cross_session_second_nonce(self):
        self.ready631();a=self.ask631()["receipt"];self.restart631()
        self.assertEqual(self.ask631(Q2,a)["receipt"]["body"]["response_sequence"],2)

    def test_126_replay_rejected_after_restart(self):
        self.ready631();a=self.ask631()["receipt"];self.restart631()
        with self.assertRaisesRegex(Hold,"replay"):self.ask631(Q1,a)

    def test_127_missing_trusted_prior_denied(self):
        self.ready631();self.ask631()
        with self.assertRaisesRegex(Hold,"required"):self.ask631(Q2)

    def test_128_forged_prior_signature_denied(self):
        self.ready631();a=self.ask631()["receipt"]
        bad=copy.deepcopy(a);bad["signature"]="AA=="
        with self.assertRaises(Hold):self.ask631(Q2,bad)

    def test_129_unenrolled_challenge_key_denied(self):
        self.ready631()
        sig=sign_request(Ed25519PrivateKey.generate(),Q1,1,self.current630)
        with self.assertRaisesRegex(Hold,"client challenge"):self.ask631(signature=sig)

    def test_130_mismatched_signed_nonce_denied(self):
        self.ready631()
        sig=sign_request(self.client631,Q2,1,self.current630)
        with self.assertRaisesRegex(Hold,"client challenge"):self.ask631(signature=sig)

    def test_131_stale_checkpoint_denied_without_consumption(self):
        self.ready631()
        with self.assertRaises(Hold):self.ask631(tip="f"*64)
        self.assertIsNone(self.service631.latest())

    def test_132_missing_export_rejected(self):
        self.ready631()
        from frozen_verifier_ack629 import ack_path629
        ack_path629(self.export629,1).unlink()
        with self.assertRaises(Hold):self.ask631()

    def test_133_missing_signed_630_checkpoint_rejected(self):
        self.ready631()
        checkpoint_path(self.retained630,self.signed630.identity,1).unlink()
        with self.assertRaises(Hold):self.ask631()

    def test_134_original_journal_required(self):
        self.ready631()
        with self.assertRaisesRegex(Hold,"source journal required"):self.ask631(source=False)

    def test_135_changed_original_source_row_rejected(self):
        self.ready631()
        self.f629.db.execute("UPDATE consumed SET receipt=?",(b"{}",))
        with self.assertRaisesRegex(Hold,"journal rollback"):self.ask631()

    def test_136_changed_ack_bytes_after_commit_denied(self):
        self.ready631();self.ask631()
        self.service631.db.execute("UPDATE consumed SET receipt=?",(b"{}",))
        with self.assertRaises(Hold):self.ask631(Q2)

    def test_137_older_valid_631_db_snapshot_denied(self):
        self.ready631();a=self.ask631()["receipt"]
        old=self.root/"631-old.db"
        with closing(sqlite3.connect(old)) as c:self.service631.db.backup(c)
        b=self.ask631(Q2,a)["receipt"]
        self.service631.close();self.service631=None
        shutil.copyfile(old,self.db631)
        for suffix in ("-wal","-shm"):
            path=Path(str(self.db631)+suffix)
            if path.exists():path.unlink()
        self.restart631()
        with self.assertRaisesRegex(Hold,"rolled back"):self.ask631(Q3,b)

    def test_138_enrollment_substitution_rejected(self):
        self.ready631();self.ask631()
        self.service631.close();self.service631=None
        with self.assertRaisesRegex(Hold,"enrollment"):
            CustodyChallenge631(self.db631,"verifier-custody-631",Ed25519PrivateKey.generate(),
                         self.client631.public_key(),self.signed630)
        self.restart631()

    def test_139_successor_630_highwater_preserves_ancestry(self):
        original,tip1=self.ready631()
        a=self.ask631()["receipt"]
        b=self.deliver629(C2,original)["receipt"]
        tip2=self.signed630.issue(2,tip1,H(raw(original)))["tip"]
        got=self.ask631(Q2,a,tip2,2,tip1,H(raw(original)))
        self.assertEqual(got["receipt"]["body"]["checkpoint"],tip2)
        self.assertEqual(got["receipt"]["body"]["response_sequence"],2)

    def test_140_independent_custody_still_hold(self):
        self.ready631()
        self.assertEqual(self.ask631()["independent_custody"],"HOLD")

def load_tests(loader,tests,pattern):
    return loader.loadTestsFromTestCase(Custody631Tests)

if __name__=="__main__":
    import unittest
    unittest.main(verbosity=2)
