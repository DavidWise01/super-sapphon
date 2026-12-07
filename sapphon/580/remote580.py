"""SAPPHON-580 signed enrollment readback across authenticated mTLS.

Local two-process-capable reference; no claim of administrative independence.
"""
import hashlib, json, secrets, socket, socketserver, sqlite3, ssl
from contextlib import closing
from succession492 import Hold, certified, canonical, digest, public, verify, ZERO
from independent579 import HistoricalEnrollment579
from remote_ack574 import _nonce

PROTO='SAPPHON-580-enrollment-readback-v1'
MAX=262144

class ExternalReadback580:
    def __init__(self,path,enrollment,signer,origin_public,pinned_enrollment,pinned_floor):
        self.path=str(path);self.enrollment=enrollment;self.signer=signer
        self.signer_public=public(signer);self.origin_public=origin_public
        self.enrollment_tip=pinned_enrollment;self.floor_tip=pinned_floor
        with closing(sqlite3.connect(self.path)) as db:
            db.execute('CREATE TABLE IF NOT EXISTS read_nonces(nonce TEXT PRIMARY KEY, request_digest TEXT NOT NULL, response BLOB NOT NULL)')
            db.commit()
    def respond(self,request):
        b=request.get('body',{}) if isinstance(request,dict) else {}
        if (not isinstance(b,dict) or b.get('protocol')!=PROTO or not _nonce(b.get('nonce'))
            or b.get('operation')!='read' or b.get('enrollment_tip')!=self.enrollment_tip
            or b.get('floor_tip')!=self.floor_tip
            or not verify(self.origin_public,b,request.get('signature',''))):
            raise Hold('untrusted external enrollment request')
        try:
            with closing(sqlite3.connect(self.path,timeout=5)) as db:
                db.execute('BEGIN IMMEDIATE')
                if db.execute('SELECT 1 FROM read_nonces WHERE nonce=?',(b['nonce'],)).fetchone():
                    raise Hold('read challenge replay')
                s=self.enrollment.audit(self.enrollment_tip,self.floor_tip)
                if not s['count']:raise Hold('empty floor is not historical retention')
                response=certified(self.signer,{'protocol':PROTO,'nonce':b['nonce'],
                    'request_digest':digest(request),'enrollment_tip':self.enrollment_tip,
                    'floor_tip':s['floor_tip'],'count':s['count'],
                    'documents':s['documents'],'enrollment_public':self.enrollment.enrollment_public,
                    'custody_count':s['custody_count']})
                db.execute('INSERT INTO read_nonces VALUES(?,?,?)',(b['nonce'],digest(request),canonical(response)))
                db.commit();return response
        except sqlite3.DatabaseError as e:raise Hold('remote readback unavailable') from e

class _Handler580(socketserver.StreamRequestHandler):
    def handle(self):
        try:
            self.request.settimeout(3)
            data=self.rfile.readline(MAX+1)
            if not data.endswith(b'\n') or len(data)>MAX:raise Hold('invalid request frame')
            obj=json.loads(data)
            out={'ok':True,'response':self.server.authority.respond(obj)}
        except (Hold,TypeError,ValueError,KeyError,OSError,ssl.SSLError) as e:
            out={'ok':False,'error':str(e)}
        try:self.wfile.write(canonical(out)+b'\n')
        except (OSError,ssl.SSLError):pass

class RemoteEnrollmentServer580(socketserver.ThreadingTCPServer):
    allow_reuse_address=True;daemon_threads=True
    def __init__(self,address,authority,cert,key,ca):
        ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version=ssl.TLSVersion.TLSv1_2
        ctx.verify_mode=ssl.CERT_REQUIRED
        ctx.load_cert_chain(str(cert),str(key));ctx.load_verify_locations(cafile=str(ca))
        self.context=ctx;self.authority=authority
        super().__init__(address,_Handler580)
    def get_request(self):
        sock,addr=super().get_request()
        try:return self.context.wrap_socket(sock,server_side=True),addr
        except BaseException:sock.close();raise

class EnrollmentClient580:
    def __init__(self,address,origin_key,external_public,enrollment_public,original_enrollment_tip,
                 original_floor_tip,server_fp,ca,cert,key):
        self.address=address;self.origin=origin_key;self.external_public=external_public
        self.enrollment_public=enrollment_public;self.etip=original_enrollment_tip;self.ftip=original_floor_tip
        self.server_fp=server_fp
        self.ctx=ssl.create_default_context(cafile=str(ca));self.ctx.minimum_version=ssl.TLSVersion.TLSv1_2
        self.ctx.load_cert_chain(str(cert),str(key))
    def read(self,nonce=None):
        nonce=nonce or secrets.token_hex(32)
        if not _nonce(nonce):raise Hold('bad nonce')
        req=certified(self.origin,{'protocol':PROTO,'operation':'read','nonce':nonce,
            'enrollment_tip':self.etip,'floor_tip':self.ftip})
        try:
            with socket.create_connection(self.address,timeout=3) as sock:
                with self.ctx.wrap_socket(sock,server_hostname='localhost') as tls:
                    tls.settimeout(3)
                    if hashlib.sha256(tls.getpeercert(binary_form=True)).hexdigest()!=self.server_fp:
                        raise Hold('unexpected TLS identity')
                    tls.sendall(canonical(req)+b'\n');raw=bytearray()
                    while not raw.endswith(b'\n'):
                        b=tls.recv(8192)
                        if not b or len(raw)+len(b)>MAX:raise Hold('truncated enrollment response')
                        raw.extend(b)
        except (OSError,ssl.SSLError,TimeoutError) as e:raise Hold('custodian readback unavailable') from e
        try:
            envelope=json.loads(raw)
            if envelope.get('ok') is not True:raise Hold('custodian refused challenge')
            response=envelope['response'];b=response['body']
            if (not verify(self.external_public,b,response['signature']) or b.get('protocol')!=PROTO
                or b.get('nonce')!=nonce or b.get('request_digest')!=digest(req)
                or b.get('enrollment_tip')!=self.etip or b.get('floor_tip')!=self.ftip
                or b.get('enrollment_public')!=self.enrollment_public):raise Hold('readback substituted')
            last=ZERO;docs=b['documents']
            if not isinstance(docs,list) or len(docs)!=b.get('count') or not docs:raise Hold('missing historic records')
            for i,cert in enumerate(docs,1):
                h=cert['body']
                if (h.get('protocol')!='SAPPHON-579-external-enrollment-v1' or h.get('kind')!='FLOOR'
                    or h.get('ordinal')!=i or h.get('previous')!=last
                    or h.get('enrollment_tip')!=self.etip
                    or not verify(self.enrollment_public,h,cert['signature'])):
                    raise Hold('invalid retained floor ancestry')
                last=digest(cert)
            if last!=self.ftip or docs[-1]['body']['custody_count']!=b.get('custody_count'):
                raise Hold('retained highwater mismatched')
            return response
        except (KeyError,TypeError,ValueError,IndexError) as e:raise Hold('unreadable historic response') from e
