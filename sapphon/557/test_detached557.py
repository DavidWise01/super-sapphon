import copy
import multiprocessing
import sqlite3
import tempfile
import unittest
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from succession492 import Hold, digest, public, certified
from detached557 import DetachedOperator557, IndependentVerifier557, signed_challenge, PROTOCOL

def exec_sql(path, query):
    db=sqlite3.connect(path)
    try:
        with db: db.execute(query)
    finally:
        db.close()

def child_readback(pipe, db_path, signer, signer_public, tip, origin_public, challenge):
    try:
        service=DetachedOperator557(db_path,signer,signer_public,tip,origin_public)
        pipe.send(('ok',service.challenge(challenge)))
    except Exception as exc:
        pipe.send(('error',str(exc)))
    finally:
        pipe.close()

class Detached557Tests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name)
        self.origin=Ed25519PrivateKey.generate(); self.operator=Ed25519PrivateKey.generate()
        self.original=certified(self.operator, {'ordinal':1, 'origin':'original'})
        self.tip=digest(self.original); self.db=self.root/'external.sqlite'
        self.service=DetachedOperator557(self.db,self.operator,public(self.operator),self.tip,public(self.origin))
        self.service.enroll(self.original)
        self.verifier=IndependentVerifier557(public(self.operator),self.tip)
    def request(self,nonce='nonce-'+'a'*32):
        return signed_challenge(self.origin,nonce,self.tip)
    def test_01_signed_external_tip(self):
        self.assertTrue(self.verifier.check(self.service.challenge(self.request()),'nonce-'+'a'*32,self.original))
    def test_02_nonce_reuse_rejected(self):
        q=self.request(); self.service.challenge(q)
        with self.assertRaises(Hold):self.service.challenge(q)
    def test_03_nonce_survives_process_restart(self):
        q=self.request();self.service.challenge(q)
        fresh=DetachedOperator557(self.db,self.operator,public(self.operator),self.tip,public(self.origin))
        with self.assertRaises(Hold):fresh.challenge(q)
    def test_04_second_nonce_independent(self):
        self.service.challenge(self.request()); self.assertTrue(self.verifier.check(self.service.challenge(self.request('nonce-'+'b'*32)),'nonce-'+'b'*32))
    def test_05_origin_replacement_detected(self):
        response=self.service.challenge(self.request())
        replacement=certified(Ed25519PrivateKey.generate(),{'ordinal':1,'origin':'replacement'})
        with self.assertRaises(Hold):self.verifier.check(response,'nonce-'+'a'*32,replacement)
    def test_06_missing_remote_floor_hold(self):
        exec_sql(self.db,'DELETE FROM floor')
        with self.assertRaises(Hold):self.service.challenge(self.request())
    def test_07_altered_remote_floor_hold(self):
        exec_sql(self.db,"UPDATE floor SET certificate='{}'")
        with self.assertRaises(Hold):self.service.audit()
    def test_08_operator_key_substitution_hold(self):
        with self.assertRaises(Hold):DetachedOperator557(self.db,Ed25519PrivateKey.generate(),public(self.operator),self.tip,public(self.origin))
    def test_09_origin_signature_substitution_hold(self):
        with self.assertRaises(Hold):self.service.challenge(signed_challenge(Ed25519PrivateKey.generate(),'nonce-'+'a'*32,self.tip))
    def test_10_response_signature_substitution_hold(self):
        resp=self.service.challenge(self.request());resp['signature']='00'
        with self.assertRaises(Hold):self.verifier.check(resp,'nonce-'+'a'*32)
    def test_11_nonce_mismatch_hold(self):
        resp=self.service.challenge(self.request())
        with self.assertRaises(Hold):self.verifier.check(resp,'nonce-'+'b'*32)
    def test_12_escrow_pin_substitution_hold(self):
        with self.assertRaises(Hold):IndependentVerifier557(public(self.operator),'')
    def test_13_idempotent_enrollment(self):
        self.service.enroll(self.original);self.assertEqual(self.service.audit(),self.original)
    def test_14_consumption_history_corruption_hold(self):
        self.service.challenge(self.request())
        exec_sql(self.db,"UPDATE consumed SET response='{}'")
        with self.assertRaises(Hold):self.service.audit()
    def test_15_conflicting_enrollment_hold(self):
        with self.assertRaises(Hold):self.service.enroll(certified(self.operator,{'ordinal':2}))
    def test_16_joint_replacement_counterexample(self):
        # Loss of both remote records and out-of-band verifier pins defeats finality.
        exec_sql(self.db,'DELETE FROM consumed');exec_sql(self.db,'DELETE FROM floor')
        other=Ed25519PrivateKey.generate(); new_cert=certified(other,{'ordinal':1,'origin':'replacement'})
        new_service=DetachedOperator557(self.db,other,public(other),digest(new_cert),public(self.origin))
        new_service.enroll(new_cert)
        new_verifier=IndependentVerifier557(public(other),digest(new_cert))
        self.assertTrue(new_verifier.check(new_service.challenge(signed_challenge(self.origin,'nonce-'+'z'*32,digest(new_cert))),'nonce-'+'z'*32))
    def test_18_separate_os_process_readback(self):
        # Forked, independent Python PID using the original enrolled operator key.
        ctx=multiprocessing.get_context('fork')
        parent, child=ctx.Pipe(duplex=False)
        nonce='nonce-'+'q'*32
        worker=ctx.Process(target=child_readback,args=(child,str(self.db),self.operator,public(self.operator),self.tip,public(self.origin),self.request(nonce)))
        worker.start();child.close()
        try:
            self.assertTrue(parent.poll(5),'child operator did not respond')
            state,payload=parent.recv()
            self.assertEqual(state,'ok',payload)
            self.assertTrue(self.verifier.check(payload,nonce,self.original))
        finally:
            parent.close();worker.join(5)
            if worker.is_alive():worker.kill();worker.join()
        self.assertEqual(worker.exitcode,0)

    def test_17_surviving_old_verifier_rejects_joint_replacement(self):
        resp=self.service.challenge(self.request());other=Ed25519PrivateKey.generate()
        spoof=certified(other,{'protocol':PROTOCOL,'nonce':'nonce-'+'a'*32,'escrow_tip':digest(certified(other,{})),'original_certificate':certified(other,{})})
        with self.assertRaises(Hold):self.verifier.check(spoof,'nonce-'+'a'*32)

if __name__=='__main__':unittest.main(verbosity=2)
