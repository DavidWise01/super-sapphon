"""SAPPHON-578: separately stored, mTLS-accessible recovery highwater custody fixture.

The custody DB and key are separate from the origin witness fixture; this does NOT
prove distinct administration, remote hosting, independent custody, or power-loss durability.
"""
import json, secrets, sqlite3
from contextlib import closing
from succession492 import Hold, canonical, certified, digest, public, verify
from remote_ack574 import _nonce
from highwater577 import READ_PROTO, HIGHWATER_PROTO, ZERO, PublicationServer577, PublicationClient577, _Handler577

RETAIN='SAPPHON-578-retain-v1'
READ='SAPPHON-578-custody-read-v1'
CHECK='SAPPHON-578-custody-checkpoint-v1'

class RetainedCustodian578:
    def __init__(self,path,custody_key,origin_public,witness_public,enrollment_pin):
        self.path=str(path);self.key=custody_key;self.custody_public=public(custody_key)
        self.origin_public=origin_public;self.witness_public=witness_public;self.pin=enrollment_pin
        try:
            with closing(sqlite3.connect(self.path)) as db:
                db.execute('''CREATE TABLE IF NOT EXISTS custody (
                  ordinal INTEGER PRIMARY KEY, predecessor TEXT NOT NULL,
                  witness_tip TEXT NOT NULL, witness_count INTEGER NOT NULL,
                  evidence BLOB NOT NULL, certificate BLOB NOT NULL, tip TEXT NOT NULL UNIQUE)''')
                db.execute('CREATE TABLE IF NOT EXISTS custody_nonces (nonce TEXT PRIMARY KEY, request_digest TEXT NOT NULL)')
                db.commit()
        except sqlite3.DatabaseError as exc: raise Hold('custodian storage unavailable') from exc
        self.audit()

    def _verify_witness(self,evidence):
        if not isinstance(evidence,dict):raise Hold('invalid witness evidence')
        b=evidence.get('body',{})
        if (not isinstance(b,dict) or b.get('protocol')!=READ_PROTO or b.get('enrollment_pin')!=self.pin
            or not verify(self.witness_public,b,evidence.get('signature',''))):raise Hold('untrusted witness readback')
        cps=b.get('checkpoints')
        if not isinstance(cps,list) or not cps:raise Hold('empty retained history is not admitted')
        tip=ZERO
        for n,cp in enumerate(cps,1):
            p=cp.get('body',{}) if isinstance(cp,dict) else {}
            if (not isinstance(p,dict) or p.get('protocol')!=HIGHWATER_PROTO or p.get('ordinal')!=n
                or p.get('predecessor')!=tip or not verify(self.witness_public,p,cp.get('signature',''))):
                raise Hold('witness historical chain invalid')
            tip=digest(cp)
        if b.get('count')!=len(cps) or b.get('tip')!=tip:raise Hold('witness readback does not match ancestry')
        return b['tip'],b['count']

    def _audit(self,db):
        rows=db.execute('SELECT ordinal,predecessor,witness_tip,witness_count,evidence,certificate,tip FROM custody ORDER BY ordinal').fetchall()
        prior=ZERO; old_count=0;certs=[]
        for n,(seq,pre,wt,wc,raw,cert_raw,tip) in enumerate(rows,1):
            try:ev=json.loads(raw); cert=json.loads(cert_raw)
            except (TypeError,ValueError) as exc:raise Hold('custody record corrupt') from exc
            witness_tip,witness_count=self._verify_witness(ev)
            b=cert.get('body',{}) if isinstance(cert,dict) else {}
            if (seq!=n or pre!=prior or wc!=witness_count or wt!=witness_tip
                or canonical(ev)!=raw or canonical(cert)!=cert_raw or digest(cert)!=tip
                or not isinstance(b,dict) or b.get('protocol')!=CHECK or b.get('ordinal')!=n
                or b.get('predecessor')!=pre or b.get('witness_tip')!=wt or b.get('witness_count')!=wc
                or b.get('witness_evidence_digest')!=digest(ev) or b.get('enrollment_pin')!=self.pin
                or b.get('custodian_public')!=self.custody_public
                or not verify(self.custody_public,b,cert.get('signature',''))
                or witness_count<=old_count):raise Hold('custody ancestry changed')
            old_count=wc;prior=tip;certs.append(cert)
        return {'count':len(rows),'tip':prior,'witness_count':old_count,'certificates':certs}

    def audit(self,pinned_tip=None):
        try:
            with closing(sqlite3.connect(self.path)) as db:state=self._audit(db)
        except sqlite3.DatabaseError as exc:raise Hold('custody DB unreadable') from exc
        if pinned_tip is not None and pinned_tip!=state['tip']:raise Hold('historical custody pin mismatch')
        return state

    def retain(self,request):
        b=request.get('body',{}) if isinstance(request,dict) else {}
        if (not isinstance(b,dict) or b.get('protocol')!=RETAIN or not _nonce(b.get('nonce'))
            or b.get('enrollment_pin')!=self.pin or not verify(self.origin_public,b,request.get('signature',''))):
            raise Hold('unauthorized custody retention')
        evidence=b.get('evidence');wt,wc=self._verify_witness(evidence)
        if wt!=b.get('witness_tip') or wc!=b.get('witness_count'):raise Hold('witness receipt substituted')
        try:
            with closing(sqlite3.connect(self.path,timeout=5)) as db:
                db.execute('BEGIN IMMEDIATE');current=self._audit(db)
                if b.get('expected_tip')!=current['tip'] or wc<=current['witness_count']:
                    raise Hold('stale custody predecessor')
                if db.execute('SELECT 1 FROM custody_nonces WHERE nonce=?',(b['nonce'],)).fetchone():
                    raise Hold('custody nonce replay')
                cert=certified(self.key,{'protocol':CHECK,'ordinal':current['count']+1,
                    'predecessor':current['tip'],'witness_tip':wt,'witness_count':wc,
                    'witness_evidence_digest':digest(evidence),'enrollment_pin':self.pin,
                    'custodian_public':self.custody_public})
                db.execute('INSERT INTO custody VALUES (?,?,?,?,?,?,?)',(current['count']+1,current['tip'],wt,wc,canonical(evidence),canonical(cert),digest(cert)))
                db.execute('INSERT INTO custody_nonces VALUES (?,?)',(b['nonce'],digest(request)))
                db.commit();return cert
        except sqlite3.DatabaseError as exc:raise Hold('custody retention unavailable') from exc

    def read(self,request):
        b=request.get('body',{}) if isinstance(request,dict) else {}
        if (not isinstance(b,dict) or b.get('protocol')!=READ or not _nonce(b.get('nonce'))
            or b.get('enrollment_pin')!=self.pin or not verify(self.origin_public,b,request.get('signature',''))):
            raise Hold('unauthorized custody challenge')
        try:
            with closing(sqlite3.connect(self.path,timeout=5)) as db:
                db.execute('BEGIN IMMEDIATE');state=self._audit(db)
                if state['tip']!=b.get('expected_tip') or state['count']!=b.get('expected_count'):
                    raise Hold('surviving custody pin differs')
                if db.execute('SELECT 1 FROM custody_nonces WHERE nonce=?',(b['nonce'],)).fetchone():raise Hold('custody challenge replay')
                reply=certified(self.key,{'protocol':READ,'challenge':b['nonce'],'request_digest':digest(request),
                    'enrollment_pin':self.pin,'count':state['count'],'tip':state['tip'],'certificates':state['certificates']})
                db.execute('INSERT INTO custody_nonces VALUES (?,?)',(b['nonce'],digest(request)))
                db.commit();return reply
        except sqlite3.DatabaseError as exc:raise Hold('custody readback unavailable') from exc

class _Handler578(_Handler577):
    def handle(self):
        try:
            self.request.settimeout(3);raw=self.rfile.readline(131073)
            if len(raw)>131072 or not raw.endswith(b'\n'):raise Hold('bad frame')
            frame=json.loads(raw)
            if not isinstance(frame,dict):raise Hold('bad envelope')
            op=frame.get('operation')
            if op=='retain':ans=self.server.authority.retain(frame.get('request'))
            elif op=='read':ans=self.server.authority.read(frame.get('request'))
            else:raise Hold('unsupported operation')
            reply={'ok':True,'response':ans}
        except (Hold,ValueError,TypeError,KeyError,OSError) as exc:reply={'ok':False,'error':str(exc)}
        try:self.wfile.write(canonical(reply)+b'\n')
        except OSError:pass

class CustodyServer578(PublicationServer577):
    def __init__(self,*args,**kwargs):
        super().__init__(*args,**kwargs);self.RequestHandlerClass=_Handler578

class CustodyClient578(PublicationClient577):
    def __init__(self,address,origin_private,custodian_public,enrollment_pin,server_fp,ca,cert,key,witness_public):
        super().__init__(address,origin_private,custodian_public,enrollment_pin,ZERO,server_fp,ca,cert,key)
        self.witness_public=witness_public
    def retain(self,evidence,expected_tip,nonce=None):
        eb=evidence.get('body',{}) if isinstance(evidence,dict) else {}
        request=certified(self.origin,{'protocol':RETAIN,'nonce':nonce or secrets.token_hex(32),
            'enrollment_pin':self.pin,'expected_tip':expected_tip,'witness_tip':eb.get('tip'),
            'witness_count':eb.get('count'),'evidence':evidence})
        cert=self._exchange({'operation':'retain','request':request});b=cert.get('body',{})
        if (not verify(self.operator_public,b,cert.get('signature','')) or b.get('protocol')!=CHECK
            or b.get('predecessor')!=expected_tip or b.get('witness_tip')!=eb.get('tip')
            or b.get('witness_count')!=eb.get('count') or b.get('witness_evidence_digest')!=digest(evidence)
            or b.get('enrollment_pin')!=self.pin):raise Hold('untrusted custody certificate')
        return cert
    def read(self,expected_tip,expected_count,nonce=None):
        req=certified(self.origin,{'protocol':READ,'nonce':nonce or secrets.token_hex(32),
            'enrollment_pin':self.pin,'expected_tip':expected_tip,'expected_count':expected_count})
        reply=self._exchange({'operation':'read','request':req});body=reply.get('body',{})
        if (not verify(self.operator_public,body,reply.get('signature','')) or body.get('protocol')!=READ
            or body.get('challenge')!=req['body']['nonce'] or body.get('request_digest')!=digest(req)
            or body.get('tip')!=expected_tip or body.get('count')!=expected_count or body.get('enrollment_pin')!=self.pin):
            raise Hold('untrusted custody readback')
        prior=ZERO
        for i,cert in enumerate(body.get('certificates',[]),1):
            b=cert.get('body',{}) if isinstance(cert,dict) else {}
            if (not isinstance(b,dict) or b.get('protocol')!=CHECK or b.get('ordinal')!=i or b.get('predecessor')!=prior
                or b.get('custodian_public')!=self.operator_public or b.get('enrollment_pin')!=self.pin
                or not verify(self.operator_public,b,cert.get('signature',''))):raise Hold('untrusted custody history')
            prior=digest(cert)
        if len(body.get('certificates',[]))!=expected_count or prior!=expected_tip:raise Hold('custody history missing')
        return reply
