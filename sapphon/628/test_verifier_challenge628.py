"""SAPPHON-628: 62 inherited controls plus 22 verifier-consumption cases.

The new challenge domain signs an exact SAPPHON-627 highwater and requires
original 625 source-journal readback. No external independent operator here.
"""
import copy
import shutil
import sqlite3
from contextlib import closing
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from dual_highwater614 import Hold,H,raw
from checkpoint619 import GENESIS
from test_response_highwater627 import ResponseHighwater627Tests
from test_custody_challenge625 import WIT,Q1,Q2,Q3
from verifier_challenge628 import VerifierChallenge628,sign_request,verify_response
from response_highwater627 import checkpoint_path

C1="verifier-checkpoint-challenge-62801"
C2="verifier-checkpoint-challenge-62802"
C3="verifier-checkpoint-challenge-62803"

class Challenge628Tests(ResponseHighwater627Tests):
    def setUp(self):
        super().setUp()
        self.verifier_key628=Ed25519PrivateKey.generate()
        self.client_key628=Ed25519PrivateKey.generate()
        self.verifier_db628=self.root/"verifier-consumption628.db"
        self.v628=VerifierChallenge628(self.verifier_db628,"retained-verifier-628",
                           self.verifier_key628,self.client_key628.public_key(),
                           self.signed627)
        self.addCleanup(lambda:self.v628.close() if self.v628 is not None else None)

    def new_session(self):
        if self.v628 is not None:self.v628.close()
        self.v628=VerifierChallenge628(self.verifier_db628,"retained-verifier-628",
                           self.verifier_key628,self.client_key628.public_key(),
                           self.signed627)

    def ask628(self,nonce=C1,prior=None,cp=None,seq=1,
               prev_cp=None,prev_response=None,source=None,signature=None):
        # Caller must explicitly provide the current externally retained checkpoint.
        target=cp if cp is not None else self.current_627
        prev=GENESIS if prior is None else H(raw(prior))
        signed=(signature if signature is not None else
                sign_request(self.client_key628,nonce,seq,target,prev))
        return self.v628.respond(nonce,seq,target,signed,prior,prev_cp,
                prev_response,self.svc if source is None else source)

    def ready(self):
        _,self.current_627=self.first_checkpoint()
        return self.current_627

    def test_63_genesis_checkpoint_consume(self):
        tip=self.ready();r=self.ask628()
        self.assertEqual(r["receipt"]["body"]["checkpoint"],tip)
        self.assertEqual(verify_response(r["receipt"],self.verifier_key628.public_key(),
                   self.client_key628.public_key(),"retained-verifier-628"),r["tip"])

    def test_64_second_one_use_nonce_chain(self):
        self.ready();a=self.ask628()["receipt"];b=self.ask628(C2,a)
        self.assertEqual(b["receipt"]["body"]["previous_response"],H(raw(a)))
        self.assertEqual(b["receipt"]["body"]["response_sequence"],2)

    def test_65_restarted_exact_second_consumption(self):
        self.ready();a=self.ask628()["receipt"]
        self.new_session()
        self.assertEqual(self.ask628(C2,a)["receipt"]["body"]["response_sequence"],2)

    def test_66_duplicate_nonce_rejected(self):
        self.ready();a=self.ask628()["receipt"]
        with self.assertRaisesRegex(Hold,"replay"):
            self.ask628(C1,a)

    def test_67_missing_retained_prior_rejected(self):
        self.ready();self.ask628()
        with self.assertRaisesRegex(Hold,"required"):
            self.ask628(C2)

    def test_68_forged_signed_prior_rejected(self):
        self.ready();a=self.ask628()["receipt"]
        bad=copy.deepcopy(a);bad["signature"]="AA=="
        with self.assertRaises(Hold):self.ask628(C2,bad)

    def test_69_wrong_client_key_rejected(self):
        self.ready()
        wrong=sign_request(Ed25519PrivateKey.generate(),C1,1,self.current_627)
        with self.assertRaisesRegex(Hold,"client challenge"):
            self.ask628(signature=wrong)

    def test_70_mismatched_signed_nonce_rejected(self):
        self.ready()
        wrong=sign_request(self.client_key628,C2,1,self.current_627)
        with self.assertRaisesRegex(Hold,"client challenge"):
            self.ask628(signature=wrong)

    def test_71_forged_current_highwater_rejected(self):
        self.ready()
        with self.assertRaises(Hold):self.ask628(cp="f"*64)

    def test_72_missing_exact_source_export_rejected(self):
        self.ready()
        from frozen_response626 import response_path
        response_path(self.out,1).unlink()
        with self.assertRaises(Hold):self.ask628()

    def test_73_missing_signed_highwater_rejected(self):
        self.ready()
        checkpoint_path(self.retained627,self.signed627.identity,1).unlink()
        with self.assertRaises(Hold):self.ask628()

    def test_74_changed_original_journal_rejected(self):
        self.ready()
        self.svc.db.execute("UPDATE consumed SET receipt=?",(b"{}",))
        with self.assertRaisesRegex(Hold,"journal rollback"):
            self.ask628()

    def test_75_missing_original_journal_parameter_denied(self):
        self.ready()
        signed=sign_request(self.client_key628,C1,1,self.current_627)
        with self.assertRaisesRegex(Hold,"source journal required"):
            self.v628.respond(C1,1,self.current_627,signed,original_journal=None)

    def test_76_failed_prevalidation_does_not_consume(self):
        self.ready()
        with self.assertRaises(Hold):self.ask628(cp="f"*64)
        self.assertIsNone(self.v628.latest())
        self.assertEqual(self.ask628()["receipt"]["body"]["response_sequence"],1)

    def test_77_local_response_bytes_mutated_denied(self):
        self.ready();self.ask628()
        self.v628.db.execute("UPDATE consumed SET receipt=?",(b"{}",))
        with self.assertRaises(Hold):self.ask628(C2)

    def test_78_local_response_digest_mutated_denied(self):
        self.ready();self.ask628()
        self.v628.db.execute("UPDATE consumed SET digest=?",("f"*64,))
        with self.assertRaises(Hold):self.ask628(C2)

    def test_79_server_key_substitution_denied_on_restart(self):
        self.ready();self.ask628()
        self.v628.close();self.v628=None
        with self.assertRaisesRegex(Hold,"enrollment"):
            VerifierChallenge628(self.verifier_db628,"retained-verifier-628",
                    Ed25519PrivateKey.generate(),self.client_key628.public_key(),self.signed627)
        self.new_session()

    def test_80_client_key_substitution_denied_on_restart(self):
        self.ready();self.ask628()
        self.v628.close();self.v628=None
        with self.assertRaisesRegex(Hold,"enrollment"):
            VerifierChallenge628(self.verifier_db628,"retained-verifier-628",
                    self.verifier_key628,Ed25519PrivateKey.generate().public_key(),self.signed627)
        self.new_session()

    def test_81_old_valid_sqlite_snapshot_denied(self):
        self.ready();a=self.ask628()["receipt"]
        backup=self.root/"old628.db"
        with closing(sqlite3.connect(backup)) as dest:self.v628.db.backup(dest)
        b=self.ask628(C2,a)["receipt"]
        self.v628.close();self.v628=None
        shutil.copyfile(backup,self.verifier_db628)
        for suffix in ("-wal","-shm"):
            p=Path(str(self.verifier_db628)+suffix)
            if p.exists():p.unlink()
        self.new_session()
        with self.assertRaisesRegex(Hold,"rolled back"):
            self.ask628(C3,b)

    def test_82_deleted_sqlite_journal_denied_with_signed_prior(self):
        self.ready();a=self.ask628()["receipt"]
        self.v628.close();self.v628=None
        self.verifier_db628.unlink()
        for suffix in ("-wal","-shm"):
            p=Path(str(self.verifier_db628)+suffix)
            if p.exists():p.unlink()
        self.new_session()
        with self.assertRaisesRegex(Hold,"rolled back"):
            self.ask628(C2,a)

    def test_83_second_highwater_current_chain(self):
        a,cp1=self.first_checkpoint()
        self.current_627=cp1
        first=self.ask628()["receipt"]
        b=self.deliver(Q2,a)["receipt"]
        cp2=self.signed627.issue(2,cp1,H(raw(a)))["tip"]
        result=self.ask628(C2,first,cp2,2,cp1,H(raw(a)))
        self.assertEqual(result["receipt"]["body"]["checkpoint"],cp2)
        self.assertEqual(result["receipt"]["body"]["response_sequence"],2)

    def test_84_external_operator_not_claimed(self):
        self.ready()
        self.assertEqual(self.ask628()["independent_custody"],"HOLD")

def load_tests(loader,tests,pattern):
    return loader.loadTestsFromTestCase(Challenge628Tests)

if __name__=="__main__":
    import unittest
    unittest.main(verbosity=2)
