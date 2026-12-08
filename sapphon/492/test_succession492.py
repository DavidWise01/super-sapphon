import os, sqlite3, tempfile, unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from succession492 import Succession,Hold,public,receipt,digest,ZERO

class Succession492Tests(unittest.TestCase):
 def setUp(self):
  self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup)
  self.path=Path(self.temp.name)/'succession.sqlite'
  self.pin=Ed25519PrivateKey.generate()
  self.keys={r:Ed25519PrivateKey.generate() for r in ('consumer','witness')}
  self.en={r:public(k) for r,k in self.keys.items()};self.en.update(pin=public(self.pin),genesis_release_tip='a'*64)
  self.tip=ZERO;self.s=Succession(self.path,self.en,self.tip);self.addCleanup(self.s.close)
 def rr(self,token=None,keys=None,epoch=None,rd=None):
  if token is None:token=os.urandom(16).hex()
  if keys is None:keys=self.keys
  st=self.s.check(self.tip)
  if epoch is None:epoch=st['epoch']
  if rd is None:rd=st['rotation_digest']
  term='b'*64
  return token,term,{role:receipt(k,role,epoch,rd,token,term) for role,k in keys.items()}
 def consume(self,t=None,term=None,rs=None):
  if t is None:t,term,rs=self.rr()
  x=self.s.consume(self.pin,t,term,rs,self.tip);self.tip=x['tip'];return x
 def rotate(self,old=None,new=None,**kwargs):
  if old is None:old=self.keys
  if new is None:new={r:Ed25519PrivateKey.generate() for r in self.keys}
  x=self.s.rotate(self.pin,old,new,self.tip,**kwargs);self.tip=x['tip'];self.keys=new;return x
 def test_01_initial_release(self):self.assertEqual(self.consume()['epoch'],0)
 def test_02_valid_dual_consent_rotation(self):self.assertEqual(self.rotate()['epoch'],1)
 def test_03_release_after_rotation(self):
  self.rotate();self.assertEqual(self.consume()['epoch'],1)
 def test_04_old_signer_revoked(self):
  old=self.keys.copy();self.rotate();t,term,rs=self.rr(keys=old)
  with self.assertRaises(Hold):self.consume(t,term,rs)
 def test_05_stale_epoch_replay(self):
  t,term,rs=self.rr();self.consume(t,term,rs);self.rotate()
  with self.assertRaises(Hold):self.consume(t,term,rs)
 def test_06_replay_same_token_with_new_epoch(self):
  t,term,rs=self.rr();self.consume(t,term,rs);self.rotate();_,term,rs=self.rr(token=t)
  with self.assertRaises(Hold):self.consume(t,term,rs)
 def test_07_wrong_successor_identity(self):
  old=self.keys.copy();foreign={r:Ed25519PrivateKey.generate() for r in old}
  consent={r:{'predecessor':'00','successor':'00'} for r in old}
  with self.assertRaises(Hold):self.rotate(old,foreign,consent_override=consent)
 def test_08_wrong_predecessor_identity(self):
  wrong={r:Ed25519PrivateKey.generate() for r in self.keys}
  with self.assertRaises(Hold):self.rotate(wrong)
 def test_09_wrong_highwater_tip(self):
  with self.assertRaises(Hold):self.s.rotate(self.pin,self.keys,{r:Ed25519PrivateKey.generate() for r in self.keys},'c'*64)
 def test_10_wrong_prior_release_tip(self):
  self.consume()
  with self.assertRaises(Hold):self.rotate(prior_release_tip='d'*64)
 def test_11_tampered_historical_signature(self):
  self.consume();self.s.db.execute("UPDATE events SET tip=? WHERE seq=1",('c'*64,))
  with self.assertRaises(Hold):self.s.audit()
 def test_12_history_truncation_with_retained_tip(self):
  self.consume();self.s.db.execute('DELETE FROM accepted');self.s.db.execute('DELETE FROM events')
  with self.assertRaises(Hold):self.s.check(self.tip)
 def test_13_cross_epoch_rotation_cold_restart(self):
  self.consume();self.rotate();self.consume();self.s.close();self.s=Succession(self.path,self.en,self.tip)
  self.assertEqual(self.s.audit()['epoch'],1)
 def test_14_substitute_receipt(self):
  t,term,rs=self.rr();rs['consumer']['body']['terminal_digest']='c'*64
  with self.assertRaises(Hold):self.consume(t,term,rs)
 def test_15_one_successful_competing_consumption(self):
  t,term,rs=self.rr()
  def worker(_):
   try:
    s=Succession(self.path,self.en,ZERO)
    try:s.consume(self.pin,t,term,rs,ZERO);return True
    finally:s.close()
   except (Hold,sqlite3.OperationalError):return False
  with ThreadPoolExecutor(max_workers=8) as pool:results=list(pool.map(worker,range(8)))
  self.assertEqual(results.count(True),1);self.assertEqual(results.count(False),7)
  self.tip=self.s.audit()['tip']
 def test_16_lost_ack_existing_record_is_rejected(self):
  self.consume();t,term,rs=self.rr();self.consume(t,term,rs)
  with self.assertRaises(Hold):self.s.consume(self.pin,t,term,rs,self.tip)
 def test_17_wrong_pin_signer(self):
  t,term,rs=self.rr()
  with self.assertRaises(Hold):self.s.consume(Ed25519PrivateKey.generate(),t,term,rs,self.tip)
 def test_18_missing_second_receipt(self):
  t,term,rs=self.rr();del rs['witness']
  with self.assertRaises(Hold):self.s.consume(self.pin,t,term,rs,self.tip)
 def test_19_failed_rotation_does_not_consume_epoch(self):
  with self.assertRaises(Hold):self.rotate(consent_override={})
  self.assertEqual(self.s.audit()['epoch'],0)
 def test_20_multiple_rotations_preserve_chain(self):
  self.consume();self.rotate();self.consume();self.rotate();self.consume()
  self.assertEqual(self.s.audit()['epoch'],2)

if __name__=='__main__':unittest.main(verbosity=2)
