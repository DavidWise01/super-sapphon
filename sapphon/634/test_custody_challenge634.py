"""SAPPHON-634: 178 inherited historical controls + 18 strict highwater challenge cases.

One CI administrator owns all keys, journals and retained pins. Independent
external finality remains HOLD even when this local suite passes.
"""
import copy
import sqlite3
import shutil
from contextlib import closing
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from test_custody_response_highwater633 import CustodyResponseHighwater633Tests
from test_custody_challenge631 import Q1 as ORIGINAL_Q1,Q2 as ORIGINAL_Q2,Q3 as ORIGINAL_Q3
from custody_response_highwater633 import checkpoint_path
from custody_challenge634 import CustodyChallenge634,sign_request,verify_response
from dual_highwater614 import H,Hold,raw
from checkpoint619 import GENESIS

Q1="custody-proof-challenge-63401"
Q2="custody-proof-challenge-63402"
Q3="custody-proof-challenge-63403"

class Custody634Tests(CustodyResponseHighwater633Tests):
    def setUp(self):
        super().setUp()
        self.client634=Ed25519PrivateKey.generate()
        self.server634=Ed25519PrivateKey.generate()
        self.db634=self.root/"verifier634.db"
        self.service634=CustodyChallenge634(self.db634,"verifier-custody-634",
                   self.server634,self.client634.public_key(),self.signed633)
        self.addCleanup(lambda:self.service634.close() if self.service634 is not None else None)

    def restart634(self):
        if self.service634 is not None:self.service634.close()
        self.service634=CustodyChallenge634(self.db634,"verifier-custody-634",
                   self.server634,self.client634.public_key(),self.signed633)

    def ready634(self):
        original,self.current633=self.first_checkpoint633()
        return original,self.current633

    def ask634(self,nonce=Q1,prior=None,tip=None,sequence=1,prior_cp=None,
               prior_original=None,signature=None,source=True):
        current=tip if tip is not None else self.current633
        old=GENESIS if prior is None else H(raw(prior))
        sig=signature if signature is not None else sign_request(self.client634,nonce,sequence,current,old)
        return self.service634.respond(nonce,sequence,current,sig,prior,
                prior_cp,prior_original,self.f632 if source else None)

    def test_179_exact_signed_genesis(self):
        _,tip=self.ready634()
        got=self.ask634()
        self.assertEqual(got["receipt"]["body"]["checkpoint"],tip)
        self.assertEqual(got["tip"],verify_response(got["receipt"],self.server634.public_key(),
                        self.client634.public_key(),"verifier-custody-634"))

    def test_180_historical_second_nonce(self):
        self.ready634();a=self.ask634()["receipt"];b=self.ask634(Q2,a)["receipt"]
        self.assertEqual(b["body"]["previous_response"],H(raw(a)))
        self.assertEqual(b["body"]["response_sequence"],2)

    def test_181_cross_session_second_nonce(self):
        self.ready634();a=self.ask634()["receipt"];self.restart634()
        self.assertEqual(self.ask634(Q2,a)["receipt"]["body"]["response_sequence"],2)

    def test_182_replay_rejected_after_restart(self):
        self.ready634();a=self.ask634()["receipt"];self.restart634()
        with self.assertRaisesRegex(Hold,"replay"):self.ask634(Q1,a)

    def test_183_missing_trusted_prior_denied(self):
        self.ready634();self.ask634()
        with self.assertRaisesRegex(Hold,"required"):self.ask634(Q2)

    def test_184_forged_prior_signature_denied(self):
        self.ready634();a=self.ask634()["receipt"]
        bad=copy.deepcopy(a);bad["signature"]="AA=="
        with self.assertRaises(Hold):self.ask634(Q2,bad)

    def test_185_unenrolled_challenge_key_denied(self):
        self.ready634()
        sig=sign_request(Ed25519PrivateKey.generate(),Q1,1,self.current633)
        with self.assertRaisesRegex(Hold,"client challenge"):self.ask634(signature=sig)

    def test_186_mismatched_signed_nonce_denied(self):
        self.ready634()
        sig=sign_request(self.client634,Q2,1,self.current633)
        with self.assertRaisesRegex(Hold,"client challenge"):self.ask634(signature=sig)

    def test_187_stale_checkpoint_denied_without_consumption(self):
        self.ready634()
        with self.assertRaises(Hold):self.ask634(tip="f"*64)
        self.assertIsNone(self.service634.latest())

    def test_188_missing_export_rejected(self):
        self.ready634()
        from frozen_custody_response632 import response_path632
        response_path632(self.export632,1).unlink()
        with self.assertRaises(Hold):self.ask634()

    def test_189_missing_signed_633_checkpoint_rejected(self):
        self.ready634()
        checkpoint_path(self.retained633,self.signed633.identity,1).unlink()
        with self.assertRaises(Hold):self.ask634()

    def test_190_original_journal_required(self):
        self.ready634()
        with self.assertRaisesRegex(Hold,"source journal required"):self.ask634(source=False)

    def test_191_changed_original_source_row_rejected(self):
        self.ready634()
        self.f632.db.execute("UPDATE consumed SET receipt=?",(b"{}",))
        with self.assertRaisesRegex(Hold,"journal rollback"):self.ask634()

    def test_192_changed_ack_bytes_after_commit_denied(self):
        self.ready634();self.ask634()
        self.service634.db.execute("UPDATE consumed SET receipt=?",(b"{}",))
        with self.assertRaises(Hold):self.ask634(Q2)

    def test_193_older_valid_634_db_snapshot_denied(self):
        self.ready634();a=self.ask634()["receipt"]
        old=self.root/"634-old.db"
        with closing(sqlite3.connect(old)) as c:self.service634.db.backup(c)
        b=self.ask634(Q2,a)["receipt"]
        self.service634.close();self.service634=None
        shutil.copyfile(old,self.db634)
        for suffix in ("-wal","-shm"):
            path=Path(str(self.db634)+suffix)
            if path.exists():path.unlink()
        self.restart634()
        with self.assertRaisesRegex(Hold,"rolled back"):self.ask634(Q3,b)

    def test_194_enrollment_substitution_rejected(self):
        self.ready634();self.ask634()
        self.service634.close();self.service634=None
        with self.assertRaisesRegex(Hold,"enrollment"):
            CustodyChallenge634(self.db634,"verifier-custody-634",Ed25519PrivateKey.generate(),
                         self.client634.public_key(),self.signed633)
        self.restart634()

    def test_195_successor_633_highwater_preserves_ancestry(self):
        original,tip1=self.ready634()
        a=self.ask634()["receipt"]
        b=self.deliver632(ORIGINAL_Q2,original)["receipt"]
        tip2=self.signed633.issue(2,tip1,H(raw(original)))["tip"]
        got=self.ask634(Q2,a,tip2,2,tip1,H(raw(original)))
        self.assertEqual(got["receipt"]["body"]["checkpoint"],tip2)
        self.assertEqual(got["receipt"]["body"]["response_sequence"],2)

    def test_196_independent_custody_still_hold(self):
        self.ready634()
        self.assertEqual(self.ask634()["independent_custody"],"HOLD")

def load_tests(loader,tests,pattern):
    return loader.loadTestsFromTestCase(Custody634Tests)

if __name__=="__main__":
    import unittest
    unittest.main(verbosity=2)
