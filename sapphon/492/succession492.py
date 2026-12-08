"""SAPPHON-492: locally retained dual-consent release-key succession reference.

Not a protected Linux UID service or independent external custodian.
Caller-held expected tip is the external rollback boundary.
"""
import json, sqlite3
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from hashlib import sha256

PROTOCOL = 'SAPPHON-492-v1'
ZERO = '0'*64
class Hold(Exception): pass

def canonical(obj):return json.dumps(obj,sort_keys=True,separators=(',',':'),ensure_ascii=True).encode()
def digest(obj):return sha256(canonical(obj)).hexdigest()
def public(key):return key.public_key().public_bytes_raw().hex()
def sign(key,body):return key.sign(canonical(body)).hex()
def verify(pk,body,signature):
 try:
  Ed25519PublicKey.from_public_bytes(bytes.fromhex(pk)).verify(bytes.fromhex(signature),canonical(body));return True
 except (Exception,):return False

def certified(key,body):return {'body':body,'signature':sign(key,body)}

class Succession:
 def __init__(self,path,enrollment,expected_tip):
  self.enrollment=enrollment.copy();self.path=Path(path)
  if (set(enrollment)!= {'consumer','witness','pin','genesis_release_tip'} or
      not all(isinstance(enrollment[k],str) and len(enrollment[k])==64 for k in enrollment)):
   raise Hold('invalid pinned enrollment')
  self.db=sqlite3.connect(self.path,timeout=10,isolation_level=None)
  self.db.execute('PRAGMA journal_mode=DELETE');self.db.execute('PRAGMA synchronous=FULL')
  self.db.execute('CREATE TABLE IF NOT EXISTS events(seq INTEGER PRIMARY KEY, previous TEXT NOT NULL,tip TEXT NOT NULL,kind TEXT NOT NULL,body TEXT NOT NULL,certificate TEXT NOT NULL)')
  self.db.execute('CREATE TABLE IF NOT EXISTS accepted(token TEXT PRIMARY KEY,seq INTEGER NOT NULL,consumer_digest TEXT NOT NULL UNIQUE,witness_digest TEXT NOT NULL UNIQUE)')
  try:self.check(expected_tip)
  except BaseException:
   self.db.close()
   raise
 def _history(self):
  return self.db.execute('SELECT seq,previous,tip,kind,body,certificate FROM events ORDER BY seq').fetchall()
 def audit(self):
  tip=ZERO;keys={'consumer':self.enrollment['consumer'],'witness':self.enrollment['witness']}
  epoch=0;rotation_digest=self.enrollment['genesis_release_tip'];release_tip=self.enrollment['genesis_release_tip'];seq=0
  accepted={};seen_receipts=set()
  for n,prev,new,kind,raw,cert_raw in self._history():
   try:b=json.loads(raw);cert=json.loads(cert_raw)
   except (ValueError,TypeError) as exc:raise Hold('corrupt event serialization') from exc
   if n!=seq+1 or prev!=tip or b.get('protocol')!=PROTOCOL or b.get('seq')!=n or b.get('previous')!=prev or cert.get('body')!=b or not verify(self.enrollment['pin'],b,cert.get('signature')) or digest(cert)!=new:raise Hold('invalid succession chain')
   if kind=='ROTATE':
    old=keys.copy()
    if b.get('kind')!='ROTATE' or b.get('epoch')!=epoch+1 or b.get('preceding_epoch')!=epoch or b.get('prior_rotation_digest')!=rotation_digest or b.get('prior_release_tip')!=release_tip:raise Hold('invalid rotation ancestry')
    newkeys=b.get('keys',{})
    if set(newkeys)!=set(old) or any(not isinstance(v,str) or len(v)!=64 or v==old[k] for k,v in newkeys.items()) or newkeys['consumer']==newkeys['witness']:raise Hold('invalid successor identities')
    if b.get('old_keys')!=old:raise Hold('changed predecessor identities')
    signatures=b.get('consent',{})
    to_sign={k:v for k,v in b.items() if k!='consent'}
    for kindname in ('consumer','witness'):
     pair=signatures.get(kindname,{})
     if not verify(old[kindname],to_sign,pair.get('predecessor')) or not verify(newkeys[kindname],to_sign,pair.get('successor')):raise Hold('missing dual-consent identity transition')
    keys=newkeys;epoch+=1;rotation_digest=new
   elif kind=='RELEASE':
    if b.get('kind')!='RELEASE' or b.get('epoch')!=epoch or b.get('rotation_digest')!=rotation_digest or not isinstance(b.get('token'),str) or len(b['token'])<16 or b['token'] in accepted:raise Hold('invalid or replayed release')
    receipts=b.get('receipts',{})
    if set(receipts)!=set(keys):raise Hold('missing source release receipt')
    for role,r in receipts.items():
     rb=r.get('body',{})
     if (rb.get('protocol')!=PROTOCOL or rb.get('kind')!='SOURCE_RELEASE' or rb.get('source')!=role or rb.get('epoch')!=epoch or rb.get('rotation_digest')!=rotation_digest or rb.get('token')!=b['token'] or rb.get('terminal_digest')!=b.get('terminal_digest') or not isinstance(rb.get('terminal_digest'),str) or len(rb['terminal_digest'])!=64 or not verify(keys[role],rb,r.get('signature'))):raise Hold('invalid source receipt or revoked signer')
     d=digest(r)
     if d in seen_receipts:raise Hold('cross-epoch receipt replay')
     seen_receipts.add(d)
    accepted[b['token']]={role:digest(r) for role,r in receipts.items()}
    release_tip=new
   else:raise Hold('unknown event kind')
   seq=n;tip=new
  dbaccepted={token:(n,c,w) for token,n,c,w in self.db.execute('SELECT token,seq,consumer_digest,witness_digest FROM accepted')}
  derived={b['token']:(int(b['seq']),d['consumer'],d['witness']) for _,_,_,kind,raw,_ in self._history() if kind=='RELEASE' for b in [json.loads(raw)] for d in [accepted[b['token']]]}
  if dbaccepted!=derived:raise Hold('conflicting consumption index')
  return {'seq':seq,'tip':tip,'epoch':epoch,'keys':keys,'rotation_digest':rotation_digest,'release_tip':release_tip}
 def check(self,expected_tip):
  own_tx=not self.db.in_transaction
  if own_tx:self.db.execute('BEGIN')
  try:
   current=self.audit()
   if expected_tip!=current['tip']:raise Hold('external tip mismatch / rollback')
   if own_tx:self.db.execute('COMMIT')
   return current
  except BaseException:
   if own_tx and self.db.in_transaction:self.db.execute('ROLLBACK')
   raise
 def _append(self,kind,body,pin_key,expected_tip):
  self.db.execute('BEGIN IMMEDIATE')
  try:
   state=self.check(expected_tip)
   if public(pin_key)!=self.enrollment['pin']:raise Hold('untrusted pin signer')
   full={'protocol':PROTOCOL,'kind':kind,'seq':state['seq']+1,'previous':state['tip'],**body}
   cert=certified(pin_key,full);tip=digest(cert)
   self.db.execute('INSERT INTO events VALUES(?,?,?,?,?,?)',(full['seq'],state['tip'],tip,kind,canonical(full).decode(),canonical(cert).decode()))
   if kind=='RELEASE':
    if self.db.execute('SELECT 1 FROM accepted WHERE token=?',(full['token'],)).fetchone():raise Hold('already consumed token')
    try:self.db.execute('INSERT INTO accepted VALUES(?,?,?,?)',(full['token'],full['seq'],digest(full['receipts']['consumer']),digest(full['receipts']['witness'])))
    except sqlite3.IntegrityError as exc:raise Hold('replayed receipt digest') from exc
   # Full replay validation of the candidate event before it becomes durable.
   if self.audit()['tip']!=tip:raise Hold('post-append ancestry mismatch')
   self.db.execute('COMMIT')
   return {'tip':tip,'certificate':cert,'epoch':full['epoch']}
  except BaseException:
   if self.db.in_transaction:self.db.execute('ROLLBACK')
   raise
 def rotate(self,pin_key,old_keys,new_keys,expected_tip,prior_release_tip=None,consent_override=None):
  state=self.check(expected_tip)
  if set(old_keys)!=set(state['keys']) or set(new_keys)!=set(state['keys']):raise Hold('incomplete rotation key roster')
  if {role:public(k) for role,k in old_keys.items()}!=state['keys']:raise Hold('stale rotation identity')
  successor={role:public(k) for role,k in new_keys.items()}
  if len(set(successor.values()))!=2 or any(successor[role]==state['keys'][role] for role in successor):raise Hold('unchanged or repeated successor')
  b={'epoch':state['epoch']+1,'preceding_epoch':state['epoch'],'prior_rotation_digest':state['rotation_digest'],'prior_release_tip':prior_release_tip or state['release_tip'],'old_keys':state['keys'],'keys':successor}
  # Predecessor and successor sign the same frozen handoff contents.
  consent={role:{'predecessor':sign(old_keys[role],{'protocol':PROTOCOL,'kind':'ROTATE','seq':state['seq']+1,'previous':state['tip'],**b}),'successor':sign(new_keys[role],{'protocol':PROTOCOL,'kind':'ROTATE','seq':state['seq']+1,'previous':state['tip'],**b})} for role in successor}
  b['consent']=consent_override if consent_override is not None else consent
  return self._append('ROTATE',b,pin_key,expected_tip)
 def consume(self,pin_key,token,terminal_digest,receipts,expected_tip):
  state=self.check(expected_tip)
  if not isinstance(token,str) or len(token)<16 or not isinstance(terminal_digest,str) or len(terminal_digest)!=64:raise Hold('invalid release identity')
  if set(receipts)!=set(state['keys']):raise Hold('incomplete release')
  body={'epoch':state['epoch'],'rotation_digest':state['rotation_digest'],'token':token,'terminal_digest':terminal_digest,'receipts':receipts}
  # Verify before persisting, then transactionally reverify through audit.
  for role,r in receipts.items():
   rb=r.get('body',{})
   if (rb.get('protocol')!=PROTOCOL or rb.get('kind')!='SOURCE_RELEASE' or rb.get('epoch')!=state['epoch'] or rb.get('rotation_digest')!=state['rotation_digest'] or rb.get('token')!=token or rb.get('source')!=role or rb.get('terminal_digest')!=terminal_digest or not verify(state['keys'][role],rb,r.get('signature'))):raise Hold('stale, forged, or substituted receipt')
  return self._append('RELEASE',body,pin_key,expected_tip)
 def close(self):self.db.close()

def receipt(key,role,epoch,rotation_digest,token,terminal_digest):
 return certified(key,{'protocol':PROTOCOL,'kind':'SOURCE_RELEASE','source':role,'epoch':epoch,'rotation_digest':rotation_digest,'token':token,'terminal_digest':terminal_digest})
