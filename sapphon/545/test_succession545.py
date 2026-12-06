import json
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric import ed25519
from succession492 import Hold, ZERO, public, canonical
from succession545 import Succession545, _verify_transition

class Succession545Tests(unittest.TestCase):
 def setUp(self):
  self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
  self.path=Path(self.tmp.name)/'succession.sqlite'
  self.old=ed25519.Ed25519PrivateKey.generate();self.operator=ed25519.Ed25519PrivateKey.generate()
  self.j=Succession545(self.path,public(self.old),public(self.operator));self.addCleanup(self.j.close)
  self.next=ed25519.Ed25519PrivateKey.generate()
 def rotate(self):return self.j.rotate(self.old,self.next,self.operator,expected_tip=ZERO,nonce='a'*64)
 def test_01_genesis(self):self.assertEqual(self.j.check(ZERO)['epoch'],0)
 def test_02_dual_succession(self):
  a=self.rotate();last=ed25519.Ed25519PrivateKey.generate()
  b=self.j.rotate(self.next,last,self.operator,expected_tip=a['tip'],nonce='b'*64)
  self.assertEqual(self.j.check(b['tip'])['public'],public(last))
 def test_03_restart_with_pinned_tip(self):
  a=self.rotate();other=Succession545(self.path,public(self.old),public(self.operator),a['tip']);other.close()
 def test_04_restart_old_tip_hold(self):
  self.rotate()
  with self.assertRaises(Hold):Succession545(self.path,public(self.old),public(self.operator),ZERO)
 def test_05_replay_old_signer_hold(self):
  a=self.rotate()
  with self.assertRaises(Hold):self.j.rotate(self.old,ed25519.Ed25519PrivateKey.generate(),self.operator,expected_tip=a['tip'])
 def test_06_unauthorized_operator_hold(self):
  with self.assertRaises(Hold):self.j.rotate(self.old,self.next,ed25519.Ed25519PrivateKey.generate(),expected_tip=ZERO)
 def test_07_wrong_expected_tip_hold(self):
  with self.assertRaises(Hold):self.j.rotate(self.old,self.next,self.operator,expected_tip='f'*64)
 def test_08_substituted_successor_signature_hold(self):
  a=self.rotate();c=json.loads(json.dumps(a['certificate']));c['signatures']['new']='0'*128
  with self.assertRaises(Hold):_verify_transition(c,public(self.old),public(self.next),public(self.operator))
 def test_09_tampered_persisted_record_hold(self):
  a=self.rotate();self.j.db.execute("UPDATE transitions SET tip=? WHERE epoch=1",('f'*64,))
  with self.assertRaises(Hold):self.j.check(a['tip'])
 def test_10_truncation_hold(self):
  a=self.rotate();self.j.db.execute('DELETE FROM transitions')
  with self.assertRaises(Hold):self.j.check(a['tip'])
 def test_11_restart_public_only_subprocess(self):
  a=self.rotate()
  code='from succession545 import Succession545;import sys;j=Succession545(*sys.argv[1:]);print(j.audit()["epoch"]);j.close()'
  r=subprocess.run([sys.executable,'-c',code,str(self.path),public(self.old),public(self.operator),a['tip']],cwd=Path(__file__).parent,capture_output=True,text=True,timeout=12)
  self.assertEqual((r.returncode,r.stdout.strip()),(0,'1'),r.stderr)
 def test_12_replaced_genesis_same_administrator_counterexample(self):
  # Expected negative security case: replacement with new trusted enrollment bypasses local ancestry.
  self.rotate();self.j.close();self.addCleanup(lambda:None)
  self.path.unlink();g=ed25519.Ed25519PrivateKey.generate();o=ed25519.Ed25519PrivateKey.generate()
  replacement=Succession545(self.path,public(g),public(o),ZERO)
  self.assertEqual(replacement.audit()['epoch'],0);replacement.close()
 def test_13_missing_history_with_expected_tip_hold(self):
  a=self.rotate();self.j.close()
  self.path.unlink()
  with self.assertRaises(Hold):Succession545(self.path,public(self.old),public(self.operator),a['tip'])
 def test_14_duplicate_nonce_not_a_global_nonce_registry(self):
  # Same nonce can recur across different epochs: NOT evidence of durable one-use nonce consumption.
  a=self.rotate();k=ed25519.Ed25519PrivateKey.generate()
  b=self.j.rotate(self.next,k,self.operator,nonce='a'*64,expected_tip=a['tip'])
  self.assertEqual(b['epoch'],2)

if __name__=='__main__':unittest.main(verbosity=2)