"""SAPPHON-547 mTLS live epoch-consumption adversarial tests."""
import json
import sqlite3
import tempfile
import threading
import unittest
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric import ed25519
from succession492 import Hold, ZERO, public, digest
from live547 import RemoteEpochAuthority547,RemoteTLSClient547,RemoteTLSServer547,LiveEpochGate547
from test_secure530 import certs

class Live547Tests(unittest.TestCase):
 def setUp(self):
  self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup)
  self.root=Path(self.temp.name);certs(self.root)
  self.old=ed25519.Ed25519PrivateKey.generate();self.op=ed25519.Ed25519PrivateKey.generate()
  self.next=ed25519.Ed25519PrivateKey.generate();self.service_key=ed25519.Ed25519PrivateKey.generate()
  self.authority=RemoteEpochAuthority547(self.root/'remote.sqlite',self.service_key,public(self.old),public(self.op))
  self.server=RemoteTLSServer547(('127.0.0.1',0),self.authority,self.root/'server.crt',self.root/'server.key',self.root/'ca.pem')
  self.thread=threading.Thread(target=self.server.serve_forever,daemon=True);self.thread.start()
  self.addCleanup(self.stop)
  self.remote=self.client()
  self.floor={'frozen':'authenticated-original-readback'}
  self.g=LiveEpochGate547(self.root/'origin.sqlite',self.root/'retained.sqlite',public(self.old),public(self.op),lambda:self.floor,digest(self.floor),self.remote)
  self.addCleanup(self.g.close)
 def stop(self):
  self.server.shutdown();self.server.server_close();self.thread.join(timeout=5)
 def client(self,**override):
  kw=dict(address=self.server.server_address,remote_public=public(self.service_key),genesis_public=public(self.old),operator_public=public(self.op),ca=self.root/'ca.pem',cert=self.root/'client.crt',key=self.root/'client.key')
  kw.update(override);return RemoteTLSClient547(**kw)
 def rotate(self,nonce='a'*64):return self.g.rotate(self.old,self.next,self.op,nonce)
 def test_01_live_mtls_genesis(self):self.assertEqual(self.g.check()['epoch'],0)
 def test_02_live_mtls_rotation_consumed(self):self.assertEqual(self.rotate(),self.remote.read())
 def test_03_two_epochs(self):
  self.rotate();third=ed25519.Ed25519PrivateKey.generate()
  self.assertEqual(self.g.rotate(self.next,third,self.op,'b'*64)['epoch'],2)
 def test_04_replayed_nonce_denied(self):
  self.rotate()
  with self.assertRaises(Hold):self.g.rotate(self.next,ed25519.Ed25519PrivateKey.generate(),self.op,'a'*64)
 def test_05_remote_ledger_rollback_denied(self):
  self.rotate()
  db=sqlite3.connect(self.authority.path);db.execute('DELETE FROM epochs');db.commit();db.close()
  with self.assertRaises(Hold):self.g.check()
 def test_06_local_rollback_denied(self):
  self.rotate();self.g.origin.db.execute('DELETE FROM consumed_nonces');self.g.origin.db.execute('DELETE FROM transitions')
  with self.assertRaises(Hold):self.g.check()
 def test_07_tampered_remote_certificate(self):
  self.rotate();db=sqlite3.connect(self.authority.path);db.execute("UPDATE epochs SET tip=?",('f'*64,));db.commit();db.close()
  with self.assertRaises(Hold):self.remote.read()
 def test_08_wrong_remote_signing_key(self):
  with self.assertRaises(Hold):self.client(remote_public=public(ed25519.Ed25519PrivateKey.generate())).read()
 def test_09_wrong_hostname(self):
  with self.assertRaises(Hold):self.client(hostname='wrong.example').read()
 def test_10_remote_unavailable_fail_closed(self):
  self.stop()
  with self.assertRaises(Hold):self.g.check()
 def test_11_interrupted_before_remote_commit(self):
  original=self.remote.rotate
  self.remote.rotate=lambda _: (_ for _ in ()).throw(Hold('interruption'))
  with self.assertRaises(Hold):self.rotate()
  self.remote.rotate=original
  with self.assertRaises(Hold):self.g.check()
  self.assertTrue(self.g.recover_remote_one()['recovered'])
  self.assertEqual(self.g.check()['epoch'],1)
 def test_12_remote_recovery_idempotent(self):
  self.rotate()
  self.assertFalse(self.g.recover_remote_one()['recovered'])
 def test_13_restart_remote_tip_survives(self):
  self.rotate()
  new=RemoteEpochAuthority547(self.authority.path,self.service_key,public(self.old),public(self.op))
  self.assertEqual(new.audit()['epoch'],1)
 def test_14_remote_duplicate_certificate_rejected(self):
  self.rotate();raw=self.g.origin.db.execute('SELECT receipt FROM transitions WHERE epoch=1').fetchone()[0]
  with self.assertRaises(Hold):self.remote.rotate(json.loads(raw))
 def test_15_joint_local_remote_replacement_counterexample(self):
  self.rotate();self.g.close()
  for n in ('origin.sqlite','retained.sqlite','remote.sqlite'):(self.root/n).unlink()
  other=ed25519.Ed25519PrivateKey.generate();operator=ed25519.Ed25519PrivateKey.generate();service=ed25519.Ed25519PrivateKey.generate()
  repl=RemoteEpochAuthority547(self.root/'remote.sqlite',service,public(other),public(operator))
  self.assertEqual(repl.audit()['epoch'],0)
  # New authority and new trusted enrollment can become a plausible genesis.
  self.assertNotEqual(public(service),public(self.service_key))
 def test_16_retained_local_tip_loss_rejected(self):
  self.rotate();self.g.retained.db.execute('DELETE FROM anchors')
  with self.assertRaises(Hold):self.g.check()

 def test_17_remote_duplicate_nonce_transaction_rolls_back(self):
  self.rotate()
  from succession492 import sign
  from succession545 import PROTOCOL
  state=self.remote.read()
  third=ed25519.Ed25519PrivateKey.generate()
  body={'protocol':PROTOCOL,'epoch':2,'previous':state['tip'],'historical_floor':state['tip'],
    'old_public':public(self.next),'new_public':public(third),
    'operator_public':public(self.op),'nonce':'a'*64}
  cert={'body':body,'signatures':{'old':sign(self.next,body), 'new':sign(third,body), 'operator':sign(self.op,body)}}
  with self.assertRaises(Hold):self.remote.rotate(cert)
  self.assertEqual(self.remote.read(),state)

if __name__=='__main__':unittest.main(verbosity=2)