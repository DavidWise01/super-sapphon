"""SAPPHON-563 persistent highwater-bound challenge admission; local mTLS reference.

A precommitted challenge is never reused after interruption.  The readback is
signed and checked against an out-of-band pinned highwater tip.  Distinct
processes do not establish independent administrative custody.
"""
import hashlib, json, secrets, socket, sqlite3, ssl
from pathlib import Path
from succession492 import Hold, certified, canonical, digest, verify
from live562 import HighwaterCustodian562, LiveHighwaterClient562, HIGH_PROTO
from remote559 import PROTO, MAX
from detached557 import signed_challenge

ADMISSION_PROTO='SAPPHON-563-highwater-admission-v1'

class ChallengeLedger563:
    def __init__(self,path,highwater_tip,ordinal):
        self.path=Path(path);self.path.parent.mkdir(parents=True,exist_ok=True)
        self.tip=highwater_tip;self.ordinal=ordinal
        db=self._open()
        try: db.execute('CREATE TABLE IF NOT EXISTS challenges (nonce TEXT PRIMARY KEY, request_digest TEXT NOT NULL, highwater_tip TEXT NOT NULL, highwater_ordinal INTEGER NOT NULL, result_digest TEXT, status TEXT NOT NULL)')
        finally:db.close()
    def _open(self):
        try:
            db=sqlite3.connect(self.path,timeout=4,isolation_level=None)
            db.execute('PRAGMA synchronous=FULL');db.execute('PRAGMA journal_mode=DELETE')
            return db
        except sqlite3.DatabaseError as e:raise Hold('challenge journal unavailable') from e
    def audit(self):
        try:
            db=self._open()
            try:
                rows=db.execute('SELECT nonce,request_digest,highwater_tip,highwater_ordinal,result_digest,status FROM challenges ORDER BY nonce').fetchall()
                for nonce,rq,tip,ordinal,result,status in rows:
                    if (not isinstance(nonce,str) or len(nonce)!=64 or any(c not in '0123456789abcdef' for c in nonce)
                        or not isinstance(rq,str) or len(rq)!=64 or tip!=self.tip or ordinal!=self.ordinal
                        or status not in ('PENDING','COMMITTED')
                        or (status=='COMMITTED' and (not isinstance(result,str) or len(result)!=64))
                        or (status=='PENDING' and result is not None)):
                        raise Hold('challenge journal ancestry mismatch')
                return [{'nonce':n,'status':s,'result_digest':r} for n,_,_,_,r,s in rows]
            finally:db.close()
        except sqlite3.DatabaseError as e:raise Hold('challenge journal unreadable') from e
    def reserve(self,nonce,request_digest,tip,ordinal):
        if tip!=self.tip or ordinal!=self.ordinal:raise Hold('stale externally pinned highwater')
        if not isinstance(nonce,str) or len(nonce)!=64 or any(c not in '0123456789abcdef' for c in nonce):raise Hold('invalid challenge nonce')
        self.audit() # Fail closed on tampering of any historical receipt.
        db=self._open()
        try:
            db.execute('BEGIN IMMEDIATE')
            db.execute('INSERT INTO challenges VALUES (?,?,?,?,?,?)',(nonce,request_digest,tip,ordinal,None,'PENDING'))
            db.commit()
        except sqlite3.IntegrityError as e:
            raise Hold('challenge already consumed') from e
        except sqlite3.DatabaseError as e:raise Hold('challenge reservation failure') from e
        finally:db.close()
    def commit(self,nonce,result_digest):
        db=self._open()
        try:
            db.execute('BEGIN IMMEDIATE')
            c=db.execute("UPDATE challenges SET result_digest=?,status='COMMITTED' WHERE nonce=? AND status='PENDING'",(result_digest,nonce))
            if c.rowcount!=1:raise Hold('no pending challenge')
            db.commit()
        except sqlite3.DatabaseError as e:raise Hold('challenge commit failure') from e
        finally:db.close()

class AdmissionCustodian563(HighwaterCustodian562):
    def __init__(self,*args,challenge_path,**kwargs):
        super().__init__(*args,**kwargs)
        state=self.highwater.audit()
        self.admissions=ChallengeLedger563(challenge_path,state['tip'],state['ordinal'])
        self.admissions.audit()
    def respond(self,request):
        b=request.get('body',{})
        nonce=b.get('nonce') if isinstance(b,dict) else None
        # The inherited checker authenticates the request. Reserve only after
        # validating signatures and envelope shape, but before original readback.
        from succession492 import verify
        if (not isinstance(b,dict) or set(b)!={'protocol','nonce','pin','historical_tip'}
            or not isinstance(request,dict) or set(request)!={'body','signature','inner'}
            or b.get('protocol')!=PROTO or b.get('pin')!=self.pin or b.get('historical_tip')!=self.body['original_tip']
            or not verify(self.body['origin_public'],b,request.get('signature',''))):
            raise Hold('invalid admission identity')
        inner=request['inner']
        if (not isinstance(inner,dict) or inner.get('body',{}).get('nonce')!=nonce or
            inner.get('body',{}).get('expected_tip')!=self.body['original_tip'] or
            not verify(self.body['origin_public'],inner.get('body',{}),inner.get('signature',''))):
            raise Hold('invalid inner identity')
        state=self.highwater.audit()
        self.admissions.reserve(nonce,digest(request),state['tip'],state['ordinal'])
        # Interruptions after reservation leave PENDING, deliberately not retriable.
        response=super().respond(request)
        self.admissions.commit(nonce,digest(response))
        return certified(self.operator_private,{'protocol':ADMISSION_PROTO,'nonce':nonce,
            'request_digest':digest(request),'historical_response':response,
            'highwater_tip':state['tip'],'highwater_ordinal':state['ordinal'],
            'result_digest':digest(response)})

class AdmissionClient563(LiveHighwaterClient562):
    def read_admission(self,nonce=None,local_history=None):
        nonce=nonce or secrets.token_hex(32)
        if not isinstance(nonce,str) or len(nonce)!=64 or any(c not in '0123456789abcdef' for c in nonce):raise Hold('invalid nonce')
        req=certified(self.origin,{'protocol':PROTO,'nonce':nonce,'pin':self.pin,'historical_tip':self.body['original_tip']})
        req['inner']=signed_challenge(self.origin,nonce,self.body['original_tip'])
        try:
            with socket.create_connection(self.address,timeout=3) as sock:
                with self.ctx.wrap_socket(sock,server_hostname='localhost') as tls:
                    tls.settimeout(3)
                    peer=hashlib.sha256(tls.getpeercert(binary_form=True)).hexdigest()
                    if peer!=self.deployment['body']['server_fingerprint']:raise Hold('unexpected TLS peer')
                    tls.sendall(canonical(req)+b'\n');raw=bytearray()
                    while not raw.endswith(b'\n'):
                        part=tls.recv(4096)
                        if not part or len(raw)+len(part)>MAX:raise Hold('remote admission unreadable')
                        raw.extend(part)
        except (OSError,ssl.SSLError,TimeoutError) as e:raise Hold('custodian unavailable') from e
        try:
            envelope=json.loads(raw)
            if envelope.get('ok') is not True:raise Hold('admission denied')
            outer=envelope['response'];b=outer['body']
            if (not verify(self.body['operator_public'],b,outer.get('signature',''))
                or b.get('protocol')!=ADMISSION_PROTO or b.get('nonce')!=nonce
                or b.get('request_digest')!=digest(req)
                or b.get('highwater_tip')!=self.checker.tip or b.get('highwater_ordinal')!=self.checker.ordinal):
                raise Hold('admission receipt untrusted')
            historic=b['historical_response'];h=historic['body']
            if (not verify(self.body['operator_public'],h,historic.get('signature',''))
                or h.get('protocol')!=HIGH_PROTO or h.get('nonce')!=nonce
                or h.get('request_digest')!=digest(req)
                or h.get('enrollment_pin')!=self.pin
                or h.get('deployment_digest')!=self.deployment_pin
                or b.get('result_digest')!=digest(historic)):
                raise Hold('historic response substituted')
            self.checker.check(h['highwater_report'])
            cert=h['historical_receipt'];cb=cert['body']
            if (not verify(self.body['operator_public'],cb,cert.get('signature',''))
                or cb.get('protocol')!=PROTO or cb.get('nonce')!=nonce
                or cb.get('request_digest')!=digest(req)
                or cb.get('enrollment_digest')!=self.pin
                or cb.get('historical_tip')!=self.body['original_tip']
                or cb.get('original_certificate')!=self.body['original_certificate']):
                raise Hold('source history substituted')
            if local_history is not None and digest(local_history)!=self.body['original_tip']:raise Hold('origin replaced')
            return b
        except (ValueError,TypeError,KeyError) as e:raise Hold('malformed admission response') from e
