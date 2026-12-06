"""SAPPHON-549 live TLS response-signing rollover checks."""
import json, sqlite3, tempfile, threading, unittest
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric import ed25519
from succession492 import Hold, ZERO, public
from test_secure530 import certs
from live547 import RemoteEpochAuthority547
from service548 import ServiceKey548, transition
from live549 import RotatingResponder549, PinnedClient549, RemoteTLSServer547

class Live549Tests(unittest.TestCase):
 def setUp(self):
  self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
  self.p=Path(self.tmp.name);certs(self.p)
  self.witness=ed25519.Ed25519PrivateKey.generate();self.operator=ed25519.Ed25519PrivateKey.generate()
  self.old=ed25519.Ed25519PrivateKey.generate();self.new=ed25519.Ed25519PrivateKey.generate()
  self.epoch=RemoteEpochAuthority547(self.p/'remote.sqlite',self.old,public(self.witness),public(self.operator))
  self.keyring=ServiceKey548(self.p/'service.sqlite',self.p/'tip.sqlite',public(self.old),public(self.operator),self.epoch,self.old)
  self.responder=RotatingResponder549(self.epoch,self.keyring)
  self.server=RemoteTLSServer547(('127.0.0.1',0),self.responder,self.p/'server.crt',self.p/'server.key',self.p/'ca.pem')
  self.thread=threading.Thread(target=self.server.serve_forever,daemon=True);self.thread.start();self.addCleanup(self.stop)
  self.client=self.make_client()
 def stop(self):
  self.server.shutdown();self.server.server_close();self.thread.join(timeout=5)
 def make_client(self,**kwargs):
  options=dict(address=self.server.server_address,genesis_public=public(self.witness),operator_public=public(self.operator),service_public=public(self.old),ca=self.p/'ca.pem',cert=self.p/'client.crt',key=self.p/'client.key')
  options.update(kwargs)
  return PinnedClient549(**options)
 def rollover(self,nonce='a'*64):
  pre=self.keyring.audit();cert=transition(self.old,self.new,self.operator,pre,nonce)
  self.responder.rotate_service_key(self.new,self.operator,nonce)
  return cert
 def test_01_live_tls_genesis(self):self.assertEqual(self.client.read()['epoch'],0)
 def test_02_tls_new_key_rejected_before_adoption(self):
  self.rollover()
  with self.assertRaises(Hold):self.client.read()
 def test_03_cross_key_proof_then_live_read(self):
  proof=self.rollover();self.client.adopt(proof,ZERO)
  self.assertEqual(self.client.read()['epoch'],0)
 def test_04_old_key_client_not_silently_upgraded(self):
  proof=self.rollover();other=self.make_client()
  with self.assertRaises(Hold):other.read()
  self.client.adopt(proof,ZERO);self.assertEqual(self.client.read()['tip'],ZERO)
 def test_05_forged_new_key_proof_rejected(self):
  proof=self.rollover();proof['signatures']['operator']='0'*128
  with self.assertRaises(Hold):self.client.adopt(proof,ZERO)
 def test_06_wrong_predecessor_rejected(self):
  proof=self.rollover();proof['body']['previous']='f'*64
  with self.assertRaises(Hold):self.client.adopt(proof,ZERO)
 def test_07_wrong_remote_tip_rejected(self):
  proof=self.rollover()
  with self.assertRaises(Hold):self.client.adopt(proof,'f'*64)
 def test_08_missing_witness_rejected(self):
  self.keyring.retained_path.unlink()
  with self.assertRaises(Hold):self.client.read()
 def test_09_interrupted_local_rotation_fails_closed(self):
  with self.assertRaises(Hold):self.responder.rotate_service_key(self.new,self.operator,'a'*64,'after_local')
  with self.assertRaises(Hold):self.client.read()
 def test_10_exact_recovery_and_client_adoption(self):
  pre=self.keyring.audit();proof=transition(self.old,self.new,self.operator,pre,'a'*64)
  with self.assertRaises(Hold):self.responder.rotate_service_key(self.new,self.operator,'a'*64,'after_local')
  self.assertTrue(self.responder.recover_service_key(self.new)['recovered'])
  self.client.adopt(proof,ZERO);self.assertEqual(self.client.read()['epoch'],0)
 def test_11_restart_successor_key(self):
  proof=self.rollover();self.client.adopt(proof,ZERO)
  replacement=ServiceKey548(self.keyring.source_path,self.keyring.retained_path,public(self.old),public(self.operator),self.epoch,self.new)
  self.responder.keys=replacement;self.assertEqual(self.client.read()['epoch'],0)
 def test_12_retired_key_rejected_after_restart(self):
  self.rollover()
  with self.assertRaises(Hold):ServiceKey548(self.keyring.source_path,self.keyring.retained_path,public(self.old),public(self.operator),self.epoch,self.old)
 def test_13_wrong_tls_hostname(self):
  bad=self.make_client(hostname='incorrect.example')
  with self.assertRaises(Hold):bad.read()
 def test_14_remote_outage(self):
  self.stop()
  with self.assertRaises(Hold):self.client.read()
 def test_15_retained_tip_truncation_rejected(self):
  self.rollover()
  with sqlite3.connect(self.keyring.retained_path) as db:db.execute('DELETE FROM retained')
  with self.assertRaises(Hold):self.client.read()
 def test_16_journal_truncation_rejected(self):
  self.rollover()
  with sqlite3.connect(self.keyring.source_path) as db:db.execute('DELETE FROM rotations')
  with self.assertRaises(Hold):self.client.read()
 def test_17_shared_admin_replacement_counterexample(self):
  self.rollover();self.keyring.source_path.unlink();self.keyring.retained_path.unlink()
  new_origin=ed25519.Ed25519PrivateKey.generate();new_op=ed25519.Ed25519PrivateKey.generate()
  replacement=ServiceKey548(self.keyring.source_path,self.keyring.retained_path,public(new_origin),public(new_op),self.epoch,new_origin)
  self.assertEqual(replacement.audit()['epoch'],0) # Vulnerability: full enrollment replacement.

if __name__=='__main__':unittest.main(verbosity=2)
