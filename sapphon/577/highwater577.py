"""SAPPHON-577: retained signed recovery-evidence highwater, local mTLS reference.

Recovered original receipt is unchanged. Recovery challenge admission and the
signed evidence checkpoint commit in the SAME SQLite transaction. Independent
physical custody, fsync-on-power-loss and cross-host finality are NOT claimed.
"""
import json, sqlite3, secrets
from contextlib import closing
from succession492 import Hold, canonical, certified, digest, verify
from remote_ack574 import _nonce, MAX
from live576 import (Custodian576, PublicationServer576, PublicationClient576,
                     RECOVER_PROTO, _Handler576)

HIGHWATER_PROTO='SAPPHON-577-recovery-highwater-v1'
READ_PROTO='SAPPHON-577-highwater-read-v1'
ZERO='0'*64

class Custodian577(Custodian576):
    def __init__(self,*args,**kwargs):
        super().__init__(*args,**kwargs)
        with closing(sqlite3.connect(self.path)) as db:
            db.execute('CREATE TABLE IF NOT EXISTS recovery_challenges (challenge TEXT PRIMARY KEY, request_digest TEXT NOT NULL)')
            db.execute('''CREATE TABLE IF NOT EXISTS recovery_highwater (
              ordinal INTEGER PRIMARY KEY, challenge TEXT NOT NULL UNIQUE,
              request_digest TEXT NOT NULL, original_digest TEXT NOT NULL,
              predecessor TEXT NOT NULL, checkpoint BLOB NOT NULL, tip TEXT NOT NULL UNIQUE)''')
            db.execute('''CREATE TABLE IF NOT EXISTS highwater_reads (
              challenge TEXT PRIMARY KEY, request_digest TEXT NOT NULL)''')
            db.commit()
        self.audit_highwater()

    def _audit_highwater(self,db):
        # Audit publication journal first: the highwater cannot anchor invented receipts.
        published=self._audit_publications(db)
        rows=db.execute('SELECT ordinal,challenge,request_digest,original_digest,predecessor,checkpoint,tip FROM recovery_highwater ORDER BY ordinal').fetchall()
        prior=ZERO; history=[]; seen=set()
        for i,(ordinal,challenge,req_digest,original_digest,predecessor,raw,tip) in enumerate(rows,1):
            if ordinal!=i or not _nonce(challenge) or challenge in seen or predecessor!=prior:
                raise Hold('recovery highwater ancestry invalid')
            seen.add(challenge)
            try: checkpoint=json.loads(raw)
            except (ValueError,TypeError) as exc:raise Hold('recovery highwater unreadable') from exc
            body=checkpoint.get('body',{}) if isinstance(checkpoint,dict) else {}
            nonce=body.get('publication_nonce')
            matched=[r for r in published['receipts'] if r['body']['nonce']==nonce]
            if len(matched)!=1:raise Hold('recovery highwater original receipt unavailable')
            if (canonical(checkpoint)!=raw or digest(checkpoint)!=tip or
                not verify(self.operator_public,body,checkpoint.get('signature','')) or
                body.get('protocol')!=HIGHWATER_PROTO or body.get('ordinal')!=i or
                body.get('challenge')!=challenge or body.get('request_digest')!=req_digest or
                body.get('original_digest')!=original_digest or body.get('predecessor')!=predecessor or
                body.get('publication_tip')!=matched[0]['body']['ack_tip'] or body.get('publication_count')!=matched[0]['body']['sequence']):
                raise Hold('recovery highwater signature or history differs')
            if digest(matched[0])!=original_digest:
                raise Hold('recovery highwater original receipt unavailable')
            c=db.execute('SELECT request_digest FROM recovery_challenges WHERE challenge=?',(challenge,)).fetchone()
            if c is None or c[0]!=req_digest:raise Hold('recovery challenge/checkpoint mismatch')
            history.append(checkpoint); prior=tip
        consumed=db.execute('SELECT COUNT(*) FROM recovery_challenges').fetchone()[0]
        if consumed!=len(rows):raise Hold('orphan recovery challenge or highwater checkpoint')
        return {'count':len(rows),'tip':prior,'checkpoints':history,
                'publication_count':published['count'],'publication_tip':published['tip']}

    def audit_highwater(self,*,pinned_tip=None,pinned_count=None):
        try:
            with closing(sqlite3.connect(self.path)) as db:state=self._audit_highwater(db)
        except sqlite3.DatabaseError as exc:raise Hold('recovery highwater database unavailable') from exc
        if pinned_tip is not None and pinned_tip!=state['tip']:raise Hold('retained recovery highwater tip mismatch')
        if pinned_count is not None and pinned_count!=state['count']:raise Hold('retained recovery highwater ordinal mismatch')
        return state

    def recover(self,request):
        body=request.get('body',{}) if isinstance(request,dict) else {}
        if (not isinstance(body,dict) or body.get('protocol')!=RECOVER_PROTO or
            body.get('operation')!='recover' or not _nonce(body.get('nonce')) or
            not _nonce(body.get('challenge')) or body.get('enrollment_pin')!=self.enrollment_pin or
            body.get('floor_tip')!=self.floor_tip or not verify(self.origin_public,body,request.get('signature',''))):
            raise Hold('invalid signed recovery challenge')
        try:
            with closing(sqlite3.connect(self.path,timeout=5)) as db:
                db.execute('BEGIN IMMEDIATE')
                published=self._audit_publications(db)
                highwater=self._audit_highwater(db)
                if body.get('expected_tip')!=published['tip'] or body.get('expected_count')!=published['count']:
                    raise Hold('remote historical publication mismatch')
                # Optional explicit verifier highwater floor. Absence is never independent custody.
                if 'pinned_recovery_tip' in body and body['pinned_recovery_tip']!=highwater['tip']:
                    raise Hold('retained recovery pin mismatch')
                if 'pinned_recovery_count' in body and body['pinned_recovery_count']!=highwater['count']:
                    raise Hold('retained recovery ordinal mismatch')
                result=db.execute('SELECT authorization_digest,signed_receipt FROM publication_nonces WHERE nonce=?',(body['nonce'],)).fetchone()
                if result is None or result[0]!=body.get('authorization_digest'):
                    raise Hold('original remote receipt missing')
                original=json.loads(result[1]); raw=result[1]
                if canonical(original)!=raw:raise Hold('original remote receipt bytes differ')
                if db.execute('SELECT 1 FROM recovery_challenges WHERE challenge=?',(body['challenge'],)).fetchone():
                    raise Hold('recovery challenge replay')
                signed=certified(self.key,{'protocol':RECOVER_PROTO,'operation':'recover',
                    'challenge':body['challenge'],'request_digest':digest(request),'nonce':body['nonce'],
                    'authorization_digest':result[0],'enrollment_pin':self.enrollment_pin,
                    'floor_tip':self.floor_tip,'count':published['count'],'tip':published['tip'],
                    'original_receipt_hex':raw.hex()})
                checkpoint=certified(self.key,{'protocol':HIGHWATER_PROTO,'ordinal':highwater['count']+1,
                    'challenge':body['challenge'],'request_digest':digest(request),
                    'publication_nonce':body['nonce'],'original_digest':digest(original),
                    'publication_tip':published['tip'],'publication_count':published['count'],
                    'predecessor':highwater['tip']})
                db.execute('INSERT INTO recovery_challenges VALUES (?,?)',(body['challenge'],digest(request)))
                db.execute('INSERT INTO recovery_highwater VALUES (?,?,?,?,?,?,?)',(
                    highwater['count']+1,body['challenge'],digest(request),digest(original),
                    highwater['tip'],canonical(checkpoint),digest(checkpoint)))
                db.commit()
                return signed
        except sqlite3.DatabaseError as exc:raise Hold('atomic recovery highwater unavailable') from exc

    def highwater_read(self,request):
        body=request.get('body',{}) if isinstance(request,dict) else {}
        if (not isinstance(body,dict) or body.get('protocol')!=READ_PROTO or
            not _nonce(body.get('challenge')) or body.get('enrollment_pin')!=self.enrollment_pin or
            not verify(self.origin_public,body,request.get('signature',''))):
            raise Hold('invalid signed historical readback challenge')
        try:
            with closing(sqlite3.connect(self.path,timeout=5)) as db:
                db.execute('BEGIN IMMEDIATE')
                state=self._audit_highwater(db)
                if body.get('expected_tip')!=state['tip'] or body.get('expected_count')!=state['count']:
                    raise Hold('historical highwater verifier pin mismatch')
                if db.execute('SELECT 1 FROM highwater_reads WHERE challenge=?',(body['challenge'],)).fetchone():
                    raise Hold('highwater readback nonce replay')
                result=certified(self.key,{'protocol':READ_PROTO,'challenge':body['challenge'],
                    'request_digest':digest(request),'enrollment_pin':self.enrollment_pin,
                    'count':state['count'],'tip':state['tip'],
                    'publication_count':state['publication_count'],'publication_tip':state['publication_tip'],
                    'checkpoints':state['checkpoints']})
                db.execute('INSERT INTO highwater_reads VALUES (?,?)',(body['challenge'],digest(request)))
                db.commit();return result
        except sqlite3.DatabaseError as exc:raise Hold('historical highwater readback unavailable') from exc

class _Handler577(_Handler576):
    def handle(self):
        try:
            self.request.settimeout(3);raw=self.rfile.readline(MAX+1)
            if len(raw)>MAX or not raw.endswith(b'\n'):raise Hold('invalid frame')
            frame=json.loads(raw)
            if not isinstance(frame,dict):raise Hold('invalid frame envelope')
            op=frame.get('operation')
            if op=='publish':result=self.server.authority.publish(frame.get('certificate'),frame.get('authorization'))
            elif op=='recover':result=self.server.authority.recover(frame.get('request'))
            elif op=='highwater':result=self.server.authority.highwater_read(frame.get('request'))
            else:raise Hold('unsupported operation')
            out={'ok':True,'response':result}
        except (Hold,ValueError,TypeError,KeyError,OSError) as exc:out={'ok':False,'error':str(exc)}
        try:self.wfile.write(canonical(out)+b'\n')
        except OSError:pass

class PublicationServer577(PublicationServer576):
    def __init__(self,*args,**kwargs):
        super().__init__(*args,**kwargs);self.RequestHandlerClass=_Handler577

class PublicationClient577(PublicationClient576):
    def read_highwater(self,expected_tip,expected_count,*,challenge=None):
        request=certified(self.origin,{'protocol':READ_PROTO,
            'challenge':challenge or secrets.token_hex(32),
            'enrollment_pin':self.pin,'expected_tip':expected_tip,'expected_count':expected_count})
        response=self._exchange({'operation':'highwater','request':request})
        b=response.get('body',{}) if isinstance(response,dict) else {}
        if (not verify(self.operator_public,b,response.get('signature','')) or
            b.get('protocol')!=READ_PROTO or b.get('challenge')!=request['body']['challenge'] or
            b.get('request_digest')!=digest(request) or b.get('enrollment_pin')!=self.pin or
            b.get('tip')!=expected_tip or b.get('count')!=expected_count):
            raise Hold('remote highwater response changed')
        last=ZERO
        if len(b.get('checkpoints',[]))!=expected_count:raise Hold('missing highwater ancestry')
        for ordinal,cp in enumerate(b['checkpoints'],1):
            p=cp.get('body',{}) if isinstance(cp,dict) else {}
            if (not verify(self.operator_public,p,cp.get('signature','')) or
                p.get('protocol')!=HIGHWATER_PROTO or p.get('ordinal')!=ordinal or
                p.get('predecessor')!=last):raise Hold('highwater certificate chain invalid')
            last=digest(cp)
        if last!=expected_tip:raise Hold('remote history differs from pin')
        return response
