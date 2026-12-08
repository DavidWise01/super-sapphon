"""SAPPHON-603: local signed dual-witness acceptance, external pins required.
Separate local journals/keys do not qualify independently operated custody.
"""
import json, sqlite3
from pathlib import Path
from contextlib import closing
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.exceptions import InvalidSignature
import hashlib

ZERO='0'*64
PROTO='SAPPHON-603-dual-response-highwater-v1'
P598='SAPPHON-598-external-adoption-highwater-v1'
P601='SAPPHON-601-original-source-challenge-v1'
P602='SAPPHON-602-original-readback-reconciliation-v1'
class Hold(Exception): pass

def canon(x): return json.dumps(x,sort_keys=True,separators=(',',':'),ensure_ascii=False).encode()
def sha(x): return hashlib.sha256(x if isinstance(x,bytes) else canon(x)).hexdigest()
def valid(x): return isinstance(x,str) and len(x)==64 and all(c in '0123456789abcdef' for c in x)
def pub(key):
 from cryptography.hazmat.primitives import serialization
 return key.public_key().public_bytes(serialization.Encoding.Raw,serialization.PublicFormat.Raw).hex()
def sign(key,body): return {'body':body,'signature':key.sign(canon(body)).hex()}
def check(c,pk):
 try:
  if not isinstance(c,dict) or set(c)!={'body','signature'} or not valid(pk): raise Hold('certificate shape or enrollment')
  Ed25519PublicKey.from_public_bytes(bytes.fromhex(pk)).verify(bytes.fromhex(c['signature']),canon(c['body']))
  return c['body']
 except (KeyError,ValueError,TypeError,InvalidSignature) as exc: raise Hold('signature mismatch') from exc

def verify_bundle(bundle,trust):
 """Authenticates original source + both original readback and recovery certificates."""
 for k in ('keeper','verifier','enrollment','a','b'):
  if not valid(trust.get(k)):raise Hold('missing enrolled signing root')
 if trust['a']==trust['b']:raise Hold('two independently enrolled keys required')
 src=bundle.get('source');s=check(src,trust['keeper'])
 if s.get('protocol')!=P598 or s.get('operation')!='accept' or s.get('enrollment_digest')!=trust['enrollment'] or s.get('ordinal')!=1 or s.get('previous_acceptance_tip')!=ZERO:raise Hold('incorrect source ancestry')
 src_tip=sha(src)
 if bundle.get('source_tip')!=src_tip:raise Hold('source highwater disagreement')
 out={}
 for side in ('a','b'):
  item=bundle.get(side)
  if not isinstance(item,dict):raise Hold('missing witness evidence')
  identity=trust['identity_'+side];pk=trust[side]
  wc=check(item.get('witness_certificate'),pk)
  q=check(item.get('original_query'),trust['verifier'])
  r=check(item.get('original_response'),pk)
  probe=check(item.get('recovery_probe'),trust['verifier'])
  envelope=check(item.get('recovery_envelope'),pk)
  witness_tip=sha(item['witness_certificate']);resp_tip=sha(item['original_response'])
  pred=item.get('previous_transcript_tip')
  if not valid(pred) or not valid(q.get('nonce')) or not valid(probe.get('nonce')):raise Hold('malformed nonce or predecessor')
  if (wc.get('protocol')!='SAPPHON-600-dual-witness-v1' or wc.get('identity')!=identity
      or wc.get('source_tip')!=src_tip or wc.get('witness_public')!=pk
      or wc.get('keeper_public')!=trust['keeper'] or wc.get('enrollment_digest')!=trust['enrollment']
      or wc.get('original_sha256')!=sha(canon(src)) or wc.get('ordinal')!=1
      or wc.get('previous_witness_tip')!=ZERO
      or q.get('protocol')!=P601 or q.get('operation')!='readback' or q.get('identity')!=identity
      or q.get('expected_witness_tip')!=witness_tip or q.get('expected_transcript_tip')!=pred
      or q.get('enrollment_digest')!=trust['enrollment']
      or r!=dict(protocol=P601,operation='readback_result',identity=identity,ordinal=1,
        nonce=q['nonce'],query_hash=sha(item['original_query']),original_sha256=sha(canon(src)),
        original_tip=src_tip,witness_tip=witness_tip,previous_transcript_tip=pred,
        enrollment_digest=trust['enrollment'])
      or probe.get('protocol')!=P602 or probe.get('operation')!='recover'
      or probe.get('identity')!=identity or probe.get('nonce')==q.get('nonce')
      or probe.get('original_request_hash')!=sha(item['original_query'])
      or probe.get('expected_witness_tip')!=witness_tip
      or probe.get('expected_predecessor_transcript_tip')!=pred
      or probe.get('enrollment_digest')!=trust['enrollment']
      or envelope!=dict(protocol=P602,operation='recover_result',identity=identity,
        probe_nonce=probe['nonce'],probe_hash=sha(item['recovery_probe']),
        original_query_hash=sha(item['original_query']),original_nonce=q['nonce'],
        witness_tip=witness_tip,previous_transcript_tip=pred,committed_transcript_tip=resp_tip,
        exact_response_sha256=sha(canon(item['original_response'])),exact_source_sha256=sha(canon(src)),
        source_tip=src_tip,enrollment_digest=trust['enrollment'])):raise Hold('altered recovered witness ancestry')
  out[side]=(witness_tip,resp_tip,pred)
 if trust['identity_a']==trust['identity_b']:raise Hold('duplicate witness identity')
 return out

class Admission603:
 def __init__(self,path,key,trust,external_tip=ZERO):
  if not valid(external_tip):raise Hold('missing externally retained admission highwater')
  self.path=Path(path);self.key=key;self.pk=pub(key);self.trust=dict(trust);self.tip=external_tip
  with closing(sqlite3.connect(self.path)) as db:
   db.execute('PRAGMA synchronous=FULL')
   db.execute('CREATE TABLE IF NOT EXISTS acceptance603 (ordinal INTEGER PRIMARY KEY,previous TEXT NOT NULL,tip TEXT UNIQUE NOT NULL,evidence BLOB NOT NULL,receipt BLOB NOT NULL)')
   db.commit()
  self.audit()
 def _audit(self,db,external_tip):
  rows=db.execute('SELECT ordinal,previous,tip,evidence,receipt FROM acceptance603 ORDER BY ordinal').fetchall();prev=ZERO
  for n,(ordinal,prior,tip,raw,receipt_raw) in enumerate(rows,1):
   try:
    bundle=json.loads(raw);receipt=json.loads(receipt_raw);out=verify_bundle(bundle,self.trust)
    expected=dict(protocol=PROTO,ordinal=n,previous_admission_tip=prev,
       source_tip=bundle['source_tip'],witness_a_tip=out['a'][0],witness_b_tip=out['b'][0],
       response_a_tip=out['a'][1],response_b_tip=out['b'][1],
       previous_transcript_a=out['a'][2],previous_transcript_b=out['b'][2],
       evidence_hash=sha(raw),enrollment_digest=self.trust['enrollment'])
    if ordinal!=n or prior!=prev or canon(bundle)!=raw or canon(receipt)!=receipt_raw or check(receipt,self.pk)!=expected or tip!=sha(receipt):raise Hold('stored acceptance changed')
    prev=tip
   except (KeyError,TypeError,ValueError) as exc:raise Hold('malformed acceptance') from exc
  if prev!=external_tip:raise Hold('retained highwater mismatch')
  return {'count':len(rows),'tip':prev}
 def audit(self):
  with closing(sqlite3.connect(self.path)) as db:return self._audit(db,self.tip)
 def admit(self,bundle,expected_previous_tip):
  if expected_previous_tip!=self.tip:raise Hold('stale external admission predecessor')
  out=verify_bundle(bundle,self.trust)
  with closing(sqlite3.connect(self.path)) as db:
   db.execute('PRAGMA synchronous=FULL');db.execute('BEGIN IMMEDIATE');state=self._audit(db,self.tip)
   if state['count']:raise Hold('multi-epoch successor requires next qualification')
   body=dict(protocol=PROTO,ordinal=state['count']+1,previous_admission_tip=state['tip'],
      source_tip=bundle['source_tip'],witness_a_tip=out['a'][0],witness_b_tip=out['b'][0],
      response_a_tip=out['a'][1],response_b_tip=out['b'][1],
      previous_transcript_a=out['a'][2],previous_transcript_b=out['b'][2],
      evidence_hash=sha(canon(bundle)),enrollment_digest=self.trust['enrollment'])
   receipt=sign(self.key,body);tip=sha(receipt)
   db.execute('INSERT INTO acceptance603 VALUES(?,?,?,?,?)',(state['count']+1,state['tip'],tip,canon(bundle),canon(receipt)))
   self.interrupt('before_commit');db.commit();self.tip=tip;return receipt
 def interrupt(self,stage):pass
