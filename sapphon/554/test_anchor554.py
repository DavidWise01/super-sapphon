import os,sqlite3,tempfile,unittest,secrets
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from succession492 import Hold,public,ZERO,digest
from anchor554 import Witness554,authorization,verify_challenge

class Anchor554Tests(unittest.TestCase):
 def setUp(self):
  self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
  self.path=Path(self.tmp.name)/'witness.sqlite'
  self.origin=Ed25519PrivateKey.generate();self.witness=Ed25519PrivateKey.generate()
  self.obj=Witness554(self.path,self.witness,public(self.origin))
  self.a='a'*64;self.b='b'*64
 def pin(self,tip,expected=ZERO):return self.obj.retain(tip,expected,authorization(self.origin,tip,expected))
 def verify(self,tip,retained):
  nonce=secrets.token_hex(20);return verify_challenge(self.obj.challenge(nonce),nonce,public(self.witness),retained,tip)
 def test_01_signed_retained_tip(self):
  r=self.pin(self.a);self.assertTrue(self.verify(self.a,digest(r)))
 def test_02_missing_pin_denied(self):
  with self.assertRaises(Hold):self.verify(self.a,'f'*64)
 def test_03_local_rollback_denied(self):
  r=self.pin(self.a)
  with self.assertRaises(Hold):self.verify(ZERO,digest(r))
 def test_04_nonce_mismatch_denied(self):
  r=self.pin(self.a)
  with self.assertRaises(Hold):verify_challenge(self.obj.challenge('1'*40),'2'*40,public(self.witness),digest(r),self.a)
 def test_05_substituted_witness_key_denied(self):
  r=self.pin(self.a);nonce='3'*40
  with self.assertRaises(Hold):verify_challenge(self.obj.challenge(nonce),nonce,public(Ed25519PrivateKey.generate()),digest(r),self.a)
 def test_06_second_tip_and_restart(self):
  r=self.pin(self.a);r2=self.pin(self.b,digest(r))
  self.obj=Witness554(self.path,self.witness,public(self.origin));self.assertTrue(self.verify(self.b,digest(r2)))
 def test_07_stale_writer_denied(self):
  r=self.pin(self.a)
  with self.assertRaises(Hold):self.pin(self.b,ZERO)
 def test_08_missing_origin_signature_denied(self):
  with self.assertRaises(Hold):self.obj.retain(self.a,ZERO,authorization(Ed25519PrivateKey.generate(),self.a,ZERO))
 def test_09_truncation_denied_by_pinned_tip(self):
  r=self.pin(self.a);r2=self.pin(self.b,digest(r))
  with sqlite3.connect(self.path) as db:db.execute('DELETE FROM tips WHERE ordinal=2')
  with self.assertRaises(Hold):self.verify(self.b,digest(r2))
 def test_10_full_witness_deletion_counterexample(self):
  r=self.pin(self.a)
  with sqlite3.connect(self.path) as db:db.execute('DELETE FROM tips')
  self.assertEqual(self.obj.audit()['receipt_tip'],ZERO)
  with self.assertRaises(Hold):self.verify(self.a,digest(r))
  # A verifier which also loses its pinned receipt tip cannot establish old history.
  self.assertEqual(self.obj.audit()['ordinal'],0)
 def test_11_corrupt_journal_denied(self):
  self.pin(self.a)
  with sqlite3.connect(self.path) as db:db.execute("UPDATE tips SET receipt='{}'")
  with self.assertRaises(Hold):self.obj.audit()
 def test_12_idempotent_same_tip(self):
  r=self.pin(self.a);r2=self.obj.retain(self.a,digest(r),authorization(self.origin,self.a,digest(r)))
  self.assertEqual(r,r2);self.assertEqual(self.obj.audit()['ordinal'],1)

if __name__=='__main__':unittest.main(verbosity=2)