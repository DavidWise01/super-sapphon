import unittest, copy, secrets, tempfile
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric import ed25519
from succession492 import Hold, public, digest, ZERO, certified
from secure530 import signed_enrollment
from anchor531 import DetachedWitness531,request531
from handoff532 import HandoffCustodian532,probe532,verify532
class Handoff532Tests(unittest.TestCase):
 def setUp(self):
  self.tmp=tempfile.TemporaryDirectory();self.path=Path(self.tmp.name)/'external.sqlite'
  self.operator,self.remote,self.fifth,self.origin,self.old,self.new=[ed25519.Ed25519PrivateKey.generate() for _ in range(6)]
  self.enrollment=signed_enrollment(self.operator,public(self.remote),public(self.fifth),public(self.origin),1,'1'*64)
  self.witness=DetachedWitness531(self.old,public(self.operator),public(self.remote),public(self.fifth),public(self.origin))
  self.anchor=self.witness.anchor(self.enrollment);self.prior=digest(self.anchor)
  self.export=self.witness.export();self.nonce=secrets.token_hex(32)
  self.c=self.open();self.cert=self.c.adopt(self.export,self.nonce);self.tip=digest(self.cert)
 def tearDown(self):
  if self.c is not None:self.c.close()
  self.tmp.cleanup()
 def open(self):return HandoffCustodian532(self.path,self.new,public(self.old),public(self.origin),public(self.operator),public(self.remote),self.prior)
 def check(self,request=None,response=None):
  req=request or probe532(self.origin,self.tip);res=response or self.c.respond(req)
  return verify532(req,res,self.tip,public(self.new),public(self.old),public(self.origin),self.prior)
 def test_01_signed_handoff(self):self.assertEqual(self.cert['body']['predecessor'],self.prior)
 def test_02_readback(self):self.assertEqual(self.check()['retained_tip'],self.tip)
 def test_03_restart_survival(self):self.c.close();self.c=self.open();self.assertEqual(self.check()['retained_tip'],self.tip)
 def test_04_idempotent(self):self.assertEqual(self.c.adopt(self.export,self.nonce),self.cert)
 def test_05_nonce_conflict(self):
  with self.assertRaises(Hold):self.c.adopt(self.export,secrets.token_hex(32))
 def test_06_truncated_export(self):
  forged=copy.deepcopy(self.export);forged['history'].clear()
  with self.assertRaises(Hold):self.c.adopt(forged,secrets.token_hex(32))
 def test_07_old_witness_substitution(self):
  forged=copy.deepcopy(self.export);forged['witness_public']=public(ed25519.Ed25519PrivateKey.generate())
  with self.assertRaises(Hold):self.c.adopt(forged,secrets.token_hex(32))
 def test_08_new_custodian_substitution(self):
  req=probe532(self.origin,self.tip);res=self.c.respond(req)
  with self.assertRaises(Hold):verify532(req,res,self.tip,public(ed25519.Ed25519PrivateKey.generate()),public(self.old),public(self.origin),self.prior)
 def test_09_replay_nonce(self):
  first=probe532(self.origin,self.tip);res=self.c.respond(first)
  with self.assertRaises(Hold):self.check(request=probe532(self.origin,self.tip),response=res)
 def test_10_rollback_local_enrollment(self):
  with self.assertRaises(Hold):self.c.respond(probe532(self.origin,self.prior))
 def test_11_corrupt_record_detected_restart(self):
  self.c.db.execute("UPDATE handoffs SET tip=? WHERE ordinal=1",(ZERO,));self.c.close()
  with self.assertRaises(Hold):self.open()
  self.c=None
 def test_12_signed_wrong_origin(self):
  req=probe532(ed25519.Ed25519PrivateKey.generate(),self.tip)
  with self.assertRaises(Hold):self.c.respond(req)
 def test_13_unprovisioned_previous(self):
  with self.assertRaises(Hold):HandoffCustodian532(self.path,self.new,public(self.old),public(self.origin),public(self.operator),public(self.remote),'bad')
 def test_14_shared_admin_rewrite_demonstration(self):
  # This is a counterexample to independent custody, not a successful finality test.
  replacement=DetachedWitness531(self.old,public(self.operator),public(self.remote),public(self.fifth),public(self.origin))
  bogus=signed_enrollment(self.operator,public(self.remote),public(self.fifth),public(self.origin),0,ZERO)
  alternate= digest(replacement.anchor(bogus))
  p=Path(self.tmp.name)/'rewritten.sqlite'
  joint=HandoffCustodian532(p,self.new,public(self.old),public(self.origin),public(self.operator),public(self.remote),alternate)
  cert=joint.adopt(replacement.export(),secrets.token_hex(32));newtip=digest(cert)
  q=probe532(self.origin,newtip)
  self.assertEqual(verify532(q,joint.respond(q),newtip,public(self.new),public(self.old),public(self.origin),alternate)['retained_tip'],newtip)
  joint.close()
if __name__=='__main__':unittest.main(verbosity=2)
