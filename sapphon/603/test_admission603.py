import copy,os,sqlite3,tempfile,unittest
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from admission603 import *

class AdmissionTests(unittest.TestCase):
 def setUp(self):
  self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup)
  self.path=Path(self.temp.name)/'admission.db'
  self.keeper=Ed25519PrivateKey.generate();self.verifier=Ed25519PrivateKey.generate()
  self.a=Ed25519PrivateKey.generate();self.b=Ed25519PrivateKey.generate();self.acceptor=Ed25519PrivateKey.generate()
  self.trust=dict(keeper=pub(self.keeper),verifier=pub(self.verifier),enrollment='1'*64,a=pub(self.a),b=pub(self.b),identity_a='witness-A',identity_b='witness-B')
  self.bundle=self.build();self.service=Admission603(self.path,self.acceptor,self.trust)
 def build(self):
  s=dict(protocol=P598,operation='accept',ordinal=1,previous_acceptance_tip=ZERO,predecessor_adoption_tip=ZERO,adopted_tip='2'*64,challenge_nonce='3'*64,challenge_hash='4'*64,original_sha256='5'*64,readback_sha256='6'*64,enrollment_digest='1'*64,adopter_public='7'*64,verifier_public=pub(self.verifier))
  original=sign(self.keeper,s);bundle=dict(source=original,source_tip=sha(original))
  for side,key,nonce in [('a',self.a,'a'*64),('b',self.b,'b'*64)]:
   ident=self.trust['identity_'+side];pk=pub(key)
   wc=sign(key,dict(protocol='SAPPHON-600-dual-witness-v1',identity=ident,ordinal=1,previous_witness_tip=ZERO,source_tip=sha(original),source_previous_tip=ZERO,source_ordinal=1,enrollment_digest='1'*64,keeper_public=pub(self.keeper),witness_public=pk,original_sha256=sha(canon(original))))
   wt=sha(wc);q=sign(self.verifier,dict(protocol=P601,operation='readback',identity=ident,nonce=nonce,expected_witness_tip=wt,expected_transcript_tip=ZERO,enrollment_digest='1'*64))
   response=sign(key,dict(protocol=P601,operation='readback_result',identity=ident,ordinal=1,nonce=nonce,query_hash=sha(q),original_sha256=sha(canon(original)),original_tip=sha(original),witness_tip=wt,previous_transcript_tip=ZERO,enrollment_digest='1'*64))
   probe=sign(self.verifier,dict(protocol=P602,operation='recover',identity=ident,nonce=('c' if side=='a' else 'd')*64,original_request_hash=sha(q),expected_witness_tip=wt,expected_predecessor_transcript_tip=ZERO,enrollment_digest='1'*64))
   envelope=sign(key,dict(protocol=P602,operation='recover_result',identity=ident,probe_nonce=probe['body']['nonce'],probe_hash=sha(probe),original_query_hash=sha(q),original_nonce=nonce,witness_tip=wt,previous_transcript_tip=ZERO,committed_transcript_tip=sha(response),exact_response_sha256=sha(canon(response)),exact_source_sha256=sha(canon(original)),source_tip=sha(original),enrollment_digest='1'*64))
   bundle[side]=dict(witness_certificate=wc,original_query=q,original_response=response,recovery_probe=probe,recovery_envelope=envelope,previous_transcript_tip=ZERO)
  return bundle
 def adopted(self):return self.service.admit(self.bundle,ZERO)
 def test_01_signed_admission(self):
  cert=self.adopted();self.assertEqual(cert['body']['source_tip'],self.bundle['source_tip'])
 def test_02_restart_pinned_tip(self):
  r=self.adopted();self.assertEqual(Admission603(self.path,self.acceptor,self.trust,sha(r)).audit()['count'],1)
 def test_03_stale_highwater_reject(self):
  self.adopted()
  with self.assertRaises(Hold):Admission603(self.path,self.acceptor,self.trust,ZERO)
 def test_04_missing_witness_reject(self):
  del self.bundle['b']
  with self.assertRaises(Hold):self.adopted()
 def test_05_forged_b_signature(self):
  self.bundle['b']['original_response']=sign(Ed25519PrivateKey.generate(),self.bundle['b']['original_response']['body'])
  with self.assertRaises(Hold):self.adopted()
 def test_06_changed_source(self):
  self.bundle['source']['body']['adopted_tip']='f'*64
  with self.assertRaises(Hold):self.adopted()
 def test_07_changed_predecessor(self):
  self.bundle['a']['previous_transcript_tip']='f'*64
  with self.assertRaises(Hold):self.adopted()
 def test_08_duplicate_key(self):
  self.service.trust['b']=self.service.trust['a']
  with self.assertRaises(Hold):self.adopted()
 def test_09_deleted_admission_journal(self):
  cert=self.adopted()
  with sqlite3.connect(self.path) as db:db.execute('DELETE FROM acceptance603')
  with self.assertRaises(Hold):Admission603(self.path,self.acceptor,self.trust,sha(cert))
 def test_10_tampered_stored_receipt(self):
  cert=self.adopted()
  with sqlite3.connect(self.path) as db:db.execute('UPDATE acceptance603 SET receipt=?',(b'{}',))
  with self.assertRaises(Hold):Admission603(self.path,self.acceptor,self.trust,sha(cert))
 def test_11_precommit_rollback(self):
  self.service.interrupt=lambda _:(_ for _ in ()).throw(RuntimeError('cut'))
  with self.assertRaises(RuntimeError):self.adopted()
  self.assertEqual(self.service.audit()['count'],0)
 def test_12_replayed_acceptance_denied(self):
  self.adopted()
  with self.assertRaises(Hold):self.service.admit(self.bundle,self.service.tip)
 def test_13_process_exit_before_commit(self):
  if not hasattr(os,'fork'):self.skipTest('POSIX required')
  pid=os.fork()
  if pid==0:
   self.service.interrupt=lambda _:os._exit(77)
   try:self.adopted()
   except BaseException:os._exit(99)
   os._exit(98)
  _,status=os.waitpid(pid,0);self.assertEqual(os.WEXITSTATUS(status),77)
  self.assertEqual(self.service.audit()['count'],0)

if __name__=='__main__':unittest.main(verbosity=2)
