"""SAPPHON-583: single-SQLite atomic original read and signed nonce anchor.

One local transaction, NOT independent custody or physical fsync power-loss proof.
"""
import hashlib, json, sqlite3, threading
from contextlib import closing
from succession492 import Hold, ZERO, canonical, certified, digest, public, verify
from provision581 import Provisioning581, PROTO as READ_PROTO
from remote_ack574 import _nonce

PROTO='SAPPHON-583-atomic-read-highwater-v1'

class AtomicRead583(Provisioning581):
    def __init__(self, path, key, anchor_key, origin_public, enrollment_public, enrollment_tip, floor_tip, pinned_tip=ZERO):
        super().__init__(path,key,origin_public,enrollment_public,enrollment_tip,floor_tip)
        self.anchor_key=anchor_key;self.anchor_pk=public(anchor_key);self.pin=pinned_tip;self.lock=threading.RLock()
        with closing(sqlite3.connect(self.path)) as db:
            db.execute('CREATE TABLE IF NOT EXISTS atomic_anchors (ordinal INTEGER PRIMARY KEY, nonce TEXT UNIQUE NOT NULL, request_hash TEXT NOT NULL, response_hash TEXT NOT NULL, previous TEXT NOT NULL, tip TEXT NOT NULL, certificate BLOB NOT NULL)')
            db.commit()
        self.audit()

    def _audit_db(self, db):
        reads=db.execute('SELECT nonce,req_hash,response FROM reads ORDER BY rowid').fetchall()
        rows=db.execute('SELECT ordinal,nonce,request_hash,response_hash,previous,tip,certificate FROM atomic_anchors ORDER BY ordinal').fetchall()
        if len(reads)!=len(rows):raise Hold('atomic read/anchor inventory mismatch')
        tip=ZERO
        for n,(r,original) in enumerate(zip(rows,reads),1):
            ord_,nonce,rh,sh,prev,claimed,raw=r
            if ord_!=n or (nonce,rh,sh)!=(original[0],original[1],hashlib.sha256(original[2]).hexdigest()) or prev!=tip:
                raise Hold('historical atomic inventory changed')
            cert=json.loads(raw)
            body={'protocol':PROTO,'ordinal':n,'nonce':nonce,'request_hash':rh,'response_hash':sh,
                  'previous':tip,'enrollment_tip':self.etip,'floor_tip':self.ftip}
            if cert.get('body')!=body or not verify(self.anchor_pk,body,cert.get('signature','')) or canonical(cert)!=raw:
                raise Hold('invalid historical anchor signature')
            tip=digest(cert)
            if claimed!=tip:raise Hold('historical anchor tip altered')
        if tip!=self.pin:raise Hold('original verifier pin differs from atomic inventory')
        return {'count':len(rows),'tip':tip}

    def audit(self):
        try:
            with closing(sqlite3.connect(self.path)) as db:return self._audit_db(db)
        except (sqlite3.DatabaseError,ValueError,TypeError,KeyError) as exc:
            raise Hold('atomic history unavailable') from exc

    def respond(self,request):
        body=request.get('body',{}) if isinstance(request,dict) else {}
        if (not isinstance(body,dict) or body.get('protocol')!=READ_PROTO or body.get('operation')!='read'
            or not _nonce(body.get('nonce')) or body.get('enrollment_tip')!=self.etip or body.get('floor_tip')!=self.ftip
            or not verify(self.origin_pk,body,request.get('signature',''))):raise Hold('untrusted atomic historical challenge')
        with self.lock:
            try:
                with closing(sqlite3.connect(self.path,timeout=5)) as db:
                    db.execute('BEGIN IMMEDIATE')
                    state=self._audit_db(db)
                    if db.execute('SELECT 1 FROM reads WHERE nonce=?',(body['nonce'],)).fetchone():raise Hold('original nonce already consumed')
                    row=db.execute('SELECT bytes,hash FROM frozen WHERE id=1').fetchone()
                    if not row:raise Hold('missing original frozen record')
                    history=self.read_frozen(row[1]);nonce=body['nonce'];rh=digest(request)
                    response=certified(self.key,{'protocol':READ_PROTO,'nonce':nonce,'request_hash':rh,
                        'enrollment_tip':self.etip,'floor_tip':self.ftip,'history_hash':row[1],'history':history})
                    response_raw=canonical(response)
                    ab={'protocol':PROTO,'ordinal':state['count']+1,'nonce':nonce,'request_hash':rh,
                        'response_hash':hashlib.sha256(response_raw).hexdigest(),'previous':state['tip'],
                        'enrollment_tip':self.etip,'floor_tip':self.ftip}
                    ac=certified(self.anchor_key,ab);nexttip=digest(ac)
                    db.execute('INSERT INTO reads VALUES(?,?,?)',(nonce,rh,response_raw))
                    self._interrupt('after_read_insert')
                    db.execute('INSERT INTO atomic_anchors VALUES(?,?,?,?,?,?,?)',
                        (ab['ordinal'],nonce,rh,ab['response_hash'],ab['previous'],nexttip,canonical(ac)))
                    self._interrupt('after_anchor_insert')
                    db.commit()
                    self.pin=nexttip
                    return response
            except sqlite3.DatabaseError as exc:raise Hold('atomic admission database error') from exc

    def _interrupt(self,point):
        """Fault injection hook: subprocess may exit without unwinding transaction."""
        return None
