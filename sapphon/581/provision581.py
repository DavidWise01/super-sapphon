"""SAPPHON-581 — frozen, signed provisioned history with nonce-bound mTLS readback.

Local reference only: administrative independence cannot be inferred from process isolation.
"""
import hashlib, json, secrets, socket, sqlite3, ssl
from contextlib import closing
from succession492 import Hold, canonical, certified, digest, public, verify, ZERO
from remote580 import RemoteEnrollmentServer580, MAX
from remote_ack574 import _nonce

PROTO='SAPPHON-581-frozen-provision-v1'

class Provisioning581:
    def __init__(self,db_path,key,origin_public,enrollment_public,enrollment_tip,floor_tip):
        self.path=str(db_path);self.key=key;self.pk=public(key);self.origin_pk=origin_public
        self.enrollment_pk=enrollment_public;self.etip=enrollment_tip;self.ftip=floor_tip
        with closing(sqlite3.connect(self.path)) as db:
            db.execute('CREATE TABLE IF NOT EXISTS frozen (id INTEGER PRIMARY KEY CHECK(id=1), bytes BLOB NOT NULL, hash TEXT NOT NULL)')
            db.execute('CREATE TABLE IF NOT EXISTS reads (nonce TEXT PRIMARY KEY, req_hash TEXT NOT NULL, response BLOB NOT NULL)')
            db.commit()

    def _validate(self,history):
        if not isinstance(history,dict) or history.get('enrollment_tip')!=self.etip or history.get('floor_tip')!=self.ftip:raise Hold('unrecognized historical enrollment')
        docs=history.get('documents')
        if not isinstance(docs,list) or not docs or history.get('count')!=len(docs):raise Hold('missing historical floors')
        prior=ZERO
        for i,cert in enumerate(docs,1):
            if not isinstance(cert,dict) or not isinstance(cert.get('body'),dict):raise Hold('malformed floor')
            b=cert['body']
            if b.get('protocol')!='SAPPHON-579-external-enrollment-v1' or b.get('kind')!='FLOOR' or b.get('ordinal')!=i or b.get('previous')!=prior or b.get('enrollment_tip')!=self.etip or not verify(self.enrollment_pk,b,cert.get('signature','')):raise Hold('invalid source history')
            prior=digest(cert)
        if prior!=self.ftip or docs[-1]['body']['custody_count']!=history.get('custody_count'):raise Hold('historical tip mismatch')
        return canonical(history)

    def install(self,history):
        payload=self._validate(history);h=hashlib.sha256(payload).hexdigest()
        try:
            with closing(sqlite3.connect(self.path,timeout=3)) as db:
                db.execute('BEGIN IMMEDIATE')
                row=db.execute('SELECT bytes,hash FROM frozen WHERE id=1').fetchone()
                if row:
                    if row!=(payload,h):raise Hold('conflicting immutable provision')
                    return h
                db.execute('INSERT INTO frozen VALUES(1,?,?)',(payload,h));db.commit()
                return h
        except sqlite3.DatabaseError as e:raise Hold('provision write unavailable') from e

    def read_frozen(self,expected_hash):
        try:
            with closing(sqlite3.connect(self.path)) as db:
                row=db.execute('SELECT bytes,hash FROM frozen WHERE id=1').fetchone()
            if not row or row[1]!=expected_hash or hashlib.sha256(row[0]).hexdigest()!=row[1]:raise Hold('missing or changed frozen provision')
            h=json.loads(row[0]);self._validate(h)
            if canonical(h)!=row[0]:raise Hold('noncanonical provision')
            return h
        except (sqlite3.DatabaseError,ValueError,TypeError) as e:raise Hold('frozen provision unreadable') from e

    def respond(self,request):
        b=request.get('body',{}) if isinstance(request,dict) else {}
        if not isinstance(b,dict) or b.get('protocol')!=PROTO or b.get('operation')!='read' or not _nonce(b.get('nonce')) or b.get('enrollment_tip')!=self.etip or b.get('floor_tip')!=self.ftip or not verify(self.origin_pk,b,request.get('signature','')):raise Hold('untrusted provisioning challenge')
        try:
            with closing(sqlite3.connect(self.path,timeout=5)) as db:
                db.execute('BEGIN IMMEDIATE')
                if db.execute('SELECT 1 FROM reads WHERE nonce=?',(b['nonce'],)).fetchone():raise Hold('provisioning challenge replay')
                row=db.execute('SELECT bytes,hash FROM frozen WHERE id=1').fetchone()
                if not row:raise Hold('missing frozen history')
                data=self.read_frozen(row[1])
                body={'protocol':PROTO,'nonce':b['nonce'],'request_hash':digest(request),'enrollment_tip':self.etip,'floor_tip':self.ftip,'history_hash':row[1],'history':data}
                cert=certified(self.key,body)
                db.execute('INSERT INTO reads VALUES(?,?,?)',(b['nonce'],digest(request),canonical(cert)))
                db.commit()
                return cert
        except sqlite3.DatabaseError as e:raise Hold('provision response failed') from e

class ProvisionClient581:
    def __init__(self,address,origin_key,provision_public,enrollment_public,enrollment_tip,floor_tip,history_hash,server_fp,ca,cert,key):
        self.address=address;self.origin=origin_key;self.ppk=provision_public;self.epk=enrollment_public
        self.etip=enrollment_tip;self.ftip=floor_tip;self.history_hash=history_hash;self.fp=server_fp
        self.ctx=ssl.create_default_context(cafile=str(ca));self.ctx.load_cert_chain(str(cert),str(key))
    def read(self,nonce=None):
        nonce=nonce or secrets.token_hex(32)
        req=certified(self.origin,{'protocol':PROTO,'operation':'read','nonce':nonce,'enrollment_tip':self.etip,'floor_tip':self.ftip})
        try:
            with socket.create_connection(self.address,timeout=3) as raw:
                with self.ctx.wrap_socket(raw,server_hostname='localhost') as tls:
                    tls.settimeout(3)
                    if hashlib.sha256(tls.getpeercert(binary_form=True)).hexdigest()!=self.fp:raise Hold('unexpected TLS certificate')
                    tls.sendall(canonical(req)+b'\n')
                    data=bytearray()
                    while not data.endswith(b'\n'):
                        part=tls.recv(8192)
                        if not part or len(data)+len(part)>MAX:raise Hold('incomplete response')
                        data.extend(part)
            envelope=json.loads(data)
            if envelope.get('ok') is not True:raise Hold('provision readback refused')
            cert=envelope['response'];b=cert['body']
            if not verify(self.ppk,b,cert['signature']) or b.get('protocol')!=PROTO or b.get('nonce')!=nonce or b.get('request_hash')!=digest(req) or b.get('enrollment_tip')!=self.etip or b.get('floor_tip')!=self.ftip or b.get('history_hash')!=self.history_hash:raise Hold('provisioning evidence substituted')
            # Recompute historical digest and signed certificate ancestry, never trust response alone.
            history=b['history'];prior=ZERO;docs=history['documents']
            if not docs or len(docs)!=history['count'] or history['enrollment_tip']!=self.etip or history['floor_tip']!=self.ftip or hashlib.sha256(canonical(history)).hexdigest()!=self.history_hash:raise Hold('frozen readback mismatched')
            for i,c in enumerate(docs,1):
                h=c['body']
                if h['protocol']!='SAPPHON-579-external-enrollment-v1' or h['kind']!='FLOOR' or h['ordinal']!=i or h['previous']!=prior or h['enrollment_tip']!=self.etip or not verify(self.epk,h,c['signature']):raise Hold('forged historical floor')
                prior=digest(c)
            if prior!=self.ftip or history['custody_count']!=docs[-1]['body']['custody_count']:raise Hold('retained tip changed')
            return cert
        except (OSError,ssl.SSLError,TimeoutError) as e:raise Hold('remote provisioning readback unavailable') from e
        except (KeyError,TypeError,ValueError,IndexError) as e:raise Hold('invalid provisioning response') from e
