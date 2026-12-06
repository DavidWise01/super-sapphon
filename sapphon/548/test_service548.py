"""SAPPHON-548 isolated service-key rotation and highwater tests."""
import json, sqlite3, tempfile, unittest
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric import ed25519
from succession492 import Hold, ZERO, public
from service548 import ServiceKey548, verify_readback

class RemoteFloor:
 def audit(self):return {'tip':ZERO}

class Service548Tests(unittest.TestCase):
 def setUp(self):
  self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup);self.p=Path(self.tmp.name)
  self.old=ed25519.Ed25519PrivateKey.generate();self.new=ed25519.Ed25519PrivateKey.generate();self.op=ed25519.Ed25519PrivateKey.generate()
  self.floor=RemoteFloor();self.k=ServiceKey548(self.p/'service.sqlite',self.p/'retained.sqlite',public(self.old),public(self.op),self.floor,self.old)
 def rotate(self,nonce='a'*64,interrupt=None):return self.k.rotate(self.new,self.op,nonce,interrupt)
 def test_01_genesis(self):self.assertEqual(self.k.audit()['epoch'],0)
 def test_02_signed_readback(self):
  s=self.k.audit();self.assertEqual(verify_readback(self.k.signed_readback('a'*64),'a'*64,s),s)
 def test_03_rotation(self):self.assertEqual(self.rotate()['public'],public(self.new))
 def test_04_restart_with_new_key(self):
  self.rotate();other=ServiceKey548(self.k.source_path,self.k.retained_path,public(self.old),public(self.op),self.floor,self.new);self.assertEqual(other.audit()['epoch'],1)
 def test_05_stale_old_private_rejected(self):
  self.rotate()
  with self.assertRaises(Hold):ServiceKey548(self.k.source_path,self.k.retained_path,public(self.old),public(self.op),self.floor,self.old)
 def test_06_operator_substitution(self):
  with self.assertRaises(Hold):self.k.rotate(self.new,ed25519.Ed25519PrivateKey.generate(),'a'*64)
 def test_07_nonce_format(self):
  with self.assertRaises(Hold):self.rotate('bad')
 def test_08_local_rollback_detected(self):
  self.rotate()
  with sqlite3.connect(self.k.source_path) as d:d.execute('DELETE FROM rotations')
  with self.assertRaises(Hold):self.k.audit()
 def test_09_retained_rollback_detected(self):
  self.rotate()
  with sqlite3.connect(self.k.retained_path) as d:d.execute('DELETE FROM retained')
  with self.assertRaises(Hold):self.k.audit()
 def test_10_interrupted_commit_recover_exact(self):
  with self.assertRaises(Hold):self.rotate(interrupt='after_local')
  with self.assertRaises(Hold):self.k.audit()
  self.assertTrue(self.k.recover_one(self.new)['recovered'])
  self.assertFalse(self.k.recover_one(self.new)['recovered'])
 def test_11_wrong_recovery_key(self):
  with self.assertRaises(Hold):self.rotate(interrupt='after_local')
  with self.assertRaises(Hold):self.k.recover_one(ed25519.Ed25519PrivateKey.generate())
 def test_12_forged_retained_certificate(self):
  self.rotate()
  with sqlite3.connect(self.k.retained_path) as d:d.execute('UPDATE retained SET tip=?',('f'*64,))
  with self.assertRaises(Hold):self.k.audit()
 def test_13_wrong_readback_nonce(self):
  s=self.k.audit()
  with self.assertRaises(Hold):verify_readback(self.k.signed_readback('a'*64),'b'*64,s)
 def test_14_changed_remote_floor_detected(self):
  self.rotate();self.floor.audit=lambda:{'tip':'b'*64}
  with self.assertRaises(Hold):self.k.audit()
 def test_15_joint_ledger_and_key_replacement_counterexample(self):
  self.rotate()
  self.k.source_path.unlink();self.k.retained_path.unlink()
  replacement=ed25519.Ed25519PrivateKey.generate();op=ed25519.Ed25519PrivateKey.generate()
  new=ServiceKey548(self.k.source_path,self.k.retained_path,public(replacement),public(op),self.floor,replacement)
  self.assertEqual(new.audit()['epoch'],0)  # This is a vulnerability, not finality proof.
 def test_16_recycled_service_key_rejected(self):
  self.rotate();op=self.op
  with self.assertRaises(Hold):self.k.rotate(self.old,op,'b'*64)

if __name__=='__main__':unittest.main(verbosity=2)
