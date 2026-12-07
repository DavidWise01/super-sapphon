"""SAPPHON-585 recovery nonce highwater. Atomic same-database admission of recovery
receipt and signed recovery anchor; separately held highwater PIN remains necessary.
Local reference, not independent custody or cross-database atomicity.
"""
import hashlib, json, sqlite3
from contextlib import closing
from succession492 import Hold, ZERO, canonical, certified, digest, public, verify
from recovery584 import Recovery584, PROTO as RECOVERY_PROTO
from remote_ack574 import _nonce
PROTO='SAPPHON-585-atomic-recovery-highwater-v1'

class RecoveryHighwater585(Recovery584):
    def __init__(self,*args,recovery_anchor_key,recovery_pin=ZERO,**kwargs):
        self.recovery_key=recovery_anchor_key
        self.recovery_public=public(recovery_anchor_key)
        self.recovery_pin=recovery_pin
        self._ready585=False
        super().__init__(*args,**kwargs)
        with closing(sqlite3.connect(self.path)) as db:
            db.execute('''CREATE TABLE IF NOT EXISTS recovery_anchors585 (
                ordinal INTEGER PRIMARY KEY, nonce TEXT UNIQUE NOT NULL,
                request_hash TEXT NOT NULL, response_hash TEXT NOT NULL,
                previous TEXT NOT NULL, tip TEXT NOT NULL, certificate BLOB NOT NULL)''')
            db.commit()
        self._ready585=True
        self.audit()

    def _audit_recovery_db(self,db):
        rows=db.execute('SELECT nonce,request_hash,original_nonce,response FROM recovery584 ORDER BY rowid').fetchall()
        anchors=db.execute('SELECT ordinal,nonce,request_hash,response_hash,previous,tip,certificate FROM recovery_anchors585 ORDER BY ordinal').fetchall()
        if len(rows)!=len(anchors):raise Hold('recovery and retained highwater disagree')
        tip=ZERO
        for i,(rec,anchor) in enumerate(zip(rows,anchors),1):
            nonce,rh,original_nonce,raw=rec
            ordinal,anonce,arh,sh,previous,claimed,acraw=anchor
            if ordinal!=i or nonce!=anonce or rh!=arh or hashlib.sha256(raw).hexdigest()!=sh or previous!=tip:
                raise Hold('recovery anchor ancestry or original response changed')
            c=json.loads(acraw)
            body={'protocol':PROTO,'ordinal':i,'nonce':nonce,'request_hash':rh,'response_hash':sh,
                  'original_nonce':original_nonce,'previous':tip,'original_read_tip':json.loads(raw)['body']['historical_tip'],
                  'enrollment_tip':self.etip,'floor_tip':self.ftip}
            if c.get('body')!=body or not verify(self.recovery_public,body,c.get('signature','')) or canonical(c)!=acraw:
                raise Hold('recovery anchor signature invalid')
            tip=digest(c)
            if tip!=claimed:raise Hold('recovery anchor tip corrupted')
        if tip!=self.recovery_pin:raise Hold('pinned recovery history unavailable or replaced')
        return {'recovery_count':len(rows),'recovery_tip':tip}

    def audit(self):
        state=super().audit()
        if not self._ready585:return state
        try:
            with closing(sqlite3.connect(self.path)) as db:
                return {**state,**self._audit_recovery_db(db)}
        except (sqlite3.DatabaseError,KeyError,TypeError,ValueError) as exc:
            raise Hold('recovery highwater history unavailable') from exc

    def _interrupt585(self,point):return None

    def recover(self,request):
        b=request.get('body',{}) if isinstance(request,dict) else {}
        if (not isinstance(b,dict) or b.get('protocol')!=RECOVERY_PROTO or b.get('operation')!='recover'
            or not _nonce(b.get('nonce')) or not _nonce(b.get('original_nonce'))
            or b['nonce']==b['original_nonce'] or b.get('enrollment_tip')!=self.etip
            or b.get('floor_tip')!=self.ftip or b.get('expected_tip')!=self.pin
            or not verify(self.origin_pk,b,request.get('signature',''))):raise Hold('untrusted recovery challenge')
        with self.lock:
            try:
                with closing(sqlite3.connect(self.path,timeout=5)) as db:
                    db.execute('BEGIN IMMEDIATE')
                    state=self._audit_db(db)
                    recovered=self._audit_recovery_db(db)
                    if state['tip']!=self.pin:raise Hold('original read highwater differs')
                    if db.execute('SELECT 1 FROM recovery584 WHERE nonce=?',(b['nonce'],)).fetchone():raise Hold('recovery nonce replay')
                    if db.execute('SELECT 1 FROM reads WHERE nonce=?',(b['nonce'],)).fetchone():raise Hold('recovery nonce was original read')
                    row=db.execute('SELECT req_hash,response FROM reads WHERE nonce=?',(b['original_nonce'],)).fetchone()
                    anchor=db.execute('SELECT ordinal,request_hash,response_hash,certificate FROM atomic_anchors WHERE nonce=?',(b['original_nonce'],)).fetchone()
                    if not row or not anchor:raise Hold('missing original signed read response')
                    raw=row[1]
                    if row[0]!=anchor[1] or hashlib.sha256(raw).hexdigest()!=anchor[2]:raise Hold('original response mismatch')
                    original=json.loads(raw)
                    if not verify(self.pk,original['body'],original['signature']) or original['body'].get('nonce')!=b['original_nonce'] or canonical(original)!=raw:
                        raise Hold('substituted original response')
                    signed=certified(self.key,{'protocol':RECOVERY_PROTO,'nonce':b['nonce'],'request_hash':digest(request),
                        'original_nonce':b['original_nonce'],'original_hash':hashlib.sha256(raw).hexdigest(),
                        'original_response':original,'anchor':json.loads(anchor[3]),
                        'historical_tip':state['tip'],'enrollment_tip':self.etip,'floor_tip':self.ftip})
                    response=canonical(signed)
                    a_body={'protocol':PROTO,'ordinal':recovered['recovery_count']+1,'nonce':b['nonce'],
                        'request_hash':digest(request),'response_hash':hashlib.sha256(response).hexdigest(),
                        'original_nonce':b['original_nonce'],'previous':recovered['recovery_tip'],
                        'original_read_tip':self.pin,'enrollment_tip':self.etip,'floor_tip':self.ftip}
                    cert=certified(self.recovery_key,a_body);new_tip=digest(cert)
                    db.execute('INSERT INTO recovery584 VALUES(?,?,?,?)',(b['nonce'],digest(request),b['original_nonce'],response))
                    self._interrupt585('after_recovery_insert')
                    db.execute('INSERT INTO recovery_anchors585 VALUES(?,?,?,?,?,?,?)',(
                        a_body['ordinal'],b['nonce'],a_body['request_hash'],a_body['response_hash'],
                        a_body['previous'],new_tip,canonical(cert)))
                    self._interrupt585('after_recovery_anchor')
                    db.commit()
                    self.recovery_pin=new_tip
                    return signed
            except (sqlite3.DatabaseError,ValueError,TypeError,KeyError) as exc:
                raise Hold('atomic recovery consumption unavailable') from exc
