"""SAPPHON-584: post-commit original read receipt recovery by fresh signed challenge.
The original read nonce is never consumed twice; recovery receipt bytes are read from
its committed row and independently matched to the signed atomic anchor.
Local SQLite and loopback mTLS reference; external administration remains HOLD.
"""
import hashlib, json, secrets, socket, sqlite3, ssl
from contextlib import closing
from succession492 import Hold, ZERO, canonical, certified, digest, verify
from atomic583 import AtomicRead583, PROTO as ANCHOR_PROTO
from provision581 import ProvisionClient581, PROTO as READ_PROTO
from remote_ack574 import _nonce
from remote580 import MAX

PROTO='SAPPHON-584-original-read-recovery-v1'

class Recovery584(AtomicRead583):
    def __init__(self,*args,**kwargs):
        super().__init__(*args,**kwargs)
        with closing(sqlite3.connect(self.path)) as db:
            db.execute('CREATE TABLE IF NOT EXISTS recovery584 (nonce TEXT PRIMARY KEY, request_hash TEXT NOT NULL, original_nonce TEXT NOT NULL, response BLOB NOT NULL)')
            db.commit()

    def audit(self):
        state=super().audit()
        # If this is a reopened 584 database, verify every stored recovery response.
        try:
            with closing(sqlite3.connect(self.path)) as db:
                exists=db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='recovery584'").fetchone()
                if not exists:return state
                records=db.execute('SELECT nonce,request_hash,original_nonce,response FROM recovery584').fetchall()
                for nonce,rh,original_nonce,payload in records:
                    signed=json.loads(payload)
                    if (not _nonce(nonce) or not _nonce(original_nonce) or signed.get('body',{}).get('protocol')!=PROTO
                        or signed['body'].get('nonce')!=nonce or signed['body'].get('request_hash')!=rh
                        or signed['body'].get('original_nonce')!=original_nonce
                        or not verify(self.pk,signed['body'],signed.get('signature','')) or canonical(signed)!=payload):
                        raise Hold('altered recovery journal')
                    row=db.execute('SELECT req_hash,response FROM reads WHERE nonce=?',(original_nonce,)).fetchone()
                    if not row or hashlib.sha256(row[1]).hexdigest()!=signed['body'].get('original_hash'):
                        raise Hold('recovery refers to missing original')
            return state
        except (sqlite3.DatabaseError,ValueError,TypeError,KeyError) as exc:
            raise Hold('unavailable historical recovery journal') from exc

    def respond(self,request):
        b=request.get('body',{}) if isinstance(request,dict) else {}
        if isinstance(b,dict) and b.get('protocol')==PROTO:
            return self.recover(request)
        return super().respond(request)

    def recover(self,request):
        b=request.get('body',{}) if isinstance(request,dict) else {}
        if (not isinstance(b,dict) or b.get('protocol')!=PROTO or b.get('operation')!='recover'
            or not _nonce(b.get('nonce')) or not _nonce(b.get('original_nonce'))
            or b['nonce']==b['original_nonce'] or b.get('enrollment_tip')!=self.etip
            or b.get('floor_tip')!=self.ftip or b.get('expected_tip')!=self.pin
            or not verify(self.origin_pk,b,request.get('signature',''))):
            raise Hold('untrusted recovery challenge')
        with self.lock:
            try:
                with closing(sqlite3.connect(self.path,timeout=5)) as db:
                    db.execute('BEGIN IMMEDIATE')
                    state=self._audit_db(db)
                    if state['tip']!=b['expected_tip']:raise Hold('changed original highwater')
                    if db.execute('SELECT 1 FROM recovery584 WHERE nonce=?',(b['nonce'],)).fetchone():raise Hold('recovery nonce replay')
                    if db.execute('SELECT 1 FROM reads WHERE nonce=?',(b['nonce'],)).fetchone():raise Hold('recovery nonce reused as read')
                    row=db.execute('SELECT req_hash,response FROM reads WHERE nonce=?',(b['original_nonce'],)).fetchone()
                    anchor=db.execute('SELECT ordinal,request_hash,response_hash,certificate FROM atomic_anchors WHERE nonce=?',(b['original_nonce'],)).fetchone()
                    if not row or not anchor:raise Hold('missing original signed response')
                    raw=row[1]
                    if row[0]!=anchor[1] or hashlib.sha256(raw).hexdigest()!=anchor[2]:raise Hold('original evidence mismatch')
                    original=json.loads(raw)
                    if (not verify(self.pk,original['body'],original['signature'])
                        or original['body'].get('nonce')!=b['original_nonce']
                        or original['body'].get('request_hash')!=row[0] or canonical(original)!=raw):
                        raise Hold('original response signature changed')
                    cert=certified(self.key,{'protocol':PROTO,'nonce':b['nonce'],'request_hash':digest(request),
                        'original_nonce':b['original_nonce'],'original_hash':hashlib.sha256(raw).hexdigest(),
                        'original_response':original,'anchor':json.loads(anchor[3]),
                        'historical_tip':state['tip'],'enrollment_tip':self.etip,'floor_tip':self.ftip})
                    db.execute('INSERT INTO recovery584 VALUES(?,?,?,?)',(b['nonce'],digest(request),b['original_nonce'],canonical(cert)))
                    db.commit()
                    return cert
            except (sqlite3.DatabaseError,ValueError,TypeError,KeyError) as exc:
                raise Hold('historical recovery unavailable') from exc

class RecoveryClient584(ProvisionClient581):
    def __init__(self,*args,anchor_public,**kwargs):
        super().__init__(*args,**kwargs);self.anchor_pk=anchor_public
    def recover(self,original_nonce,expected_tip,nonce=None):
        nonce=nonce or secrets.token_hex(32)
        req=certified(self.origin,{'protocol':PROTO,'operation':'recover','nonce':nonce,
            'original_nonce':original_nonce,'expected_tip':expected_tip,'enrollment_tip':self.etip,'floor_tip':self.ftip})
        try:
            with socket.create_connection(self.address,timeout=3) as sock:
                with self.ctx.wrap_socket(sock,server_hostname='localhost') as tls:
                    tls.settimeout(3)
                    if hashlib.sha256(tls.getpeercert(binary_form=True)).hexdigest()!=self.fp:raise Hold('unexpected TLS certificate')
                    tls.sendall(canonical(req)+b'\n');raw=bytearray()
                    while not raw.endswith(b'\n'):
                        part=tls.recv(8192)
                        if not part or len(raw)+len(part)>MAX:raise Hold('truncated recovery response')
                        raw.extend(part)
            envelope=json.loads(raw)
            if envelope.get('ok') is not True:raise Hold('historical receipt unavailable')
            response=envelope['response'];b=response['body']
            if (not verify(self.ppk,b,response['signature']) or b.get('protocol')!=PROTO
                or b.get('nonce')!=nonce or b.get('request_hash')!=digest(req)
                or b.get('original_nonce')!=original_nonce or b.get('historical_tip')!=expected_tip
                or b.get('enrollment_tip')!=self.etip or b.get('floor_tip')!=self.ftip):raise Hold('substituted recovery certificate')
            original=b['original_response'];ac=b['anchor'];ab=ac['body']
            if (not verify(self.ppk,original['body'],original['signature'])
                or original['body'].get('protocol')!=READ_PROTO or original['body'].get('nonce')!=original_nonce
                or hashlib.sha256(canonical(original)).hexdigest()!=b.get('original_hash')
                or not verify(self.anchor_pk,ab,ac['signature']) or ab.get('protocol')!=ANCHOR_PROTO
                or ab.get('nonce')!=original_nonce or ab.get('response_hash')!=b['original_hash']):
                raise Hold('untrusted original response or anchor')
            return original
        except (OSError,ssl.SSLError,ValueError,TypeError,KeyError) as exc:
            raise Hold('authenticated recovery readback failed') from exc
