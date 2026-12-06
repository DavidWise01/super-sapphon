"""SAPPHON-544: mTLS witness with pinned signed historical genesis.

Reference implementation. Local TLS / separate process is NOT proof of independent
administrative custody. External custodian must own enrollment outside origin control.
"""
import json
import secrets
import socket
import socketserver
import ssl
from pathlib import Path
from succession492 import Hold, certified, digest, public
from handoff532 import _signed
from remote543 import WitnessService543, PROTOCOL, MAX
from external542 import ExternalFloor542

ENROLL='SAPPHON-544-protected-genesis-v1'

def create_enrollment(operator_private, witness_public, pin_public, floor):
    if floor is None: raise Hold('cannot enroll absent history')
    return certified(operator_private,{'protocol':ENROLL,'witness_public':witness_public,
        'pin_public':pin_public,'sequence':floor['sequence'],
        'journal_ordinal':floor['journal_ordinal'],
        'journal_digest':floor['journal_digest'],
        'certificate_hash':floor['certificate_hash']})

def verify_enrollment(enrollment, operator_public, witness_public, pin_public):
    body=_signed(enrollment,operator_public)
    if set(body)!={'protocol','witness_public','pin_public','sequence','journal_ordinal','journal_digest','certificate_hash'}:
        raise Hold('historical enrollment schema mismatch')
    if body['protocol']!=ENROLL or body['witness_public']!=witness_public or body['pin_public']!=pin_public:
        raise Hold('historical enrollment identities mismatch')
    if type(body['sequence']) is not int or body['sequence']<1 or type(body['journal_ordinal']) is not int or body['journal_ordinal']<0:
        raise Hold('invalid historical enrollment ordinal')
    if any(not isinstance(body[k],str) or len(body[k])!=64 for k in ('journal_digest','certificate_hash')):
        raise Hold('invalid historical enrollment digest')
    return body

class GuardedWitness544(WitnessService543):
    """Read-only historical readback with a frozen enrolled head; fails closed on rollback.

    Enrollment pins the EXACT head. A new head requires a new external enrollment.
    This reference deliberately does not expose an unapproved record operation.
    """
    def __init__(self,database,witness_private,pin_public,enrollment,operator_public):
        self.enrolled=verify_enrollment(enrollment,operator_public,public(witness_private),pin_public)
        self.enrollment_digest=digest(enrollment)
        super().__init__(database,witness_private,pin_public)
        self.check_floor()
    def check_floor(self):
        db=ExternalFloor542(self.db_path,self.public)
        try: tip=db.read()
        finally: db.close()
        fields=('sequence','journal_ordinal','journal_digest','certificate_hash')
        if tip is None or any(tip[k]!=self.enrolled[k] for k in fields):
            raise Hold('enrolled historical floor missing, rolled back, or advanced')
        return tip
    def respond(self,query):
        if not isinstance(query,dict) or set(query)!={'protocol','op','nonce','pin'} or query.get('op')!='read':
            raise Hold('enrolled witness is read-only')
        # Original 543 validates nonce, protocol and returns Ed25519-signed response.
        with self.lock: self.check_floor()
        result=super().respond(query)
        # Verify again after processing to reject a changed observed head.
        self.check_floor()
        body=dict(result['body']); body['enrollment_digest']=self.enrollment_digest
        return certified(self.private,body)

class _Handler(socketserver.StreamRequestHandler):
    def handle(self):
        try:
            self.request.settimeout(3)
            wire=self.rfile.readline(MAX+1)
            if not wire or len(wire)>MAX or not wire.endswith(b'\n'):raise Hold('request frame invalid')
            query=json.loads(wire)
            signed=self.server.authority.respond(query)
            out={'ok':True,'certificate':signed}
        except (Hold,ValueError,KeyError,TypeError) as e:
            out={'ok':False,'error':str(e)}
        self.wfile.write((json.dumps(out,sort_keys=True,separators=(',',':'))+'\n').encode())

class TLSServer544(socketserver.ThreadingTCPServer):
    allow_reuse_address=True
    daemon_threads=True
    def __init__(self,address,authority,server_cert,server_key,client_ca):
        ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version=ssl.TLSVersion.TLSv1_2
        ctx.verify_mode=ssl.CERT_REQUIRED
        ctx.load_cert_chain(str(server_cert),str(server_key))
        ctx.load_verify_locations(cafile=str(client_ca))
        self.context=ctx
        self.authority=authority
        super().__init__(address,_Handler)
    def get_request(self):
        sock,addr=super().get_request()
        try:return self.context.wrap_socket(sock,server_side=True),addr
        except BaseException:
            sock.close();raise

class TLSClient544:
    def __init__(self,address,witness_public,enrollment,operator_public,pin_public,server_ca,client_cert,client_key,hostname='localhost',timeout=3):
        self.address=address;self.witness_public=witness_public;self.timeout=timeout;self.hostname=hostname
        self.enrolled=verify_enrollment(enrollment,operator_public,witness_public,pin_public)
        self.enrollment_digest=digest(enrollment)
        ctx=ssl.create_default_context(ssl.Purpose.SERVER_AUTH,cafile=str(server_ca))
        ctx.check_hostname=True;ctx.minimum_version=ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(str(client_cert),str(client_key))
        self.context=ctx
    def read(self,nonce=None):
        nonce=nonce or secrets.token_hex(32)
        if not isinstance(nonce,str) or len(nonce)!=64 or any(c not in '0123456789abcdef' for c in nonce):raise Hold('invalid nonce')
        query={'protocol':PROTOCOL,'op':'read','nonce':nonce,'pin':None}
        wire=(json.dumps(query,sort_keys=True,separators=(',',':'))+'\n').encode()
        try:
            with socket.create_connection(self.address,timeout=self.timeout) as sock:
                sock.settimeout(self.timeout)
                with self.context.wrap_socket(sock,server_hostname=self.hostname) as tls:
                    tls.sendall(wire)
                    raw=b''
                    while not raw.endswith(b'\n'):
                        part=tls.recv(4096)
                        if not part or len(raw)+len(part)>MAX:raise Hold('invalid remote frame')
                        raw+=part
        except (OSError,ssl.SSLError,TimeoutError) as e:raise Hold('mTLS witness unavailable') from e
        try:
            reply=json.loads(raw)
            if reply.get('ok') is not True:raise Hold(reply.get('error','witness HOLD'))
            body=_signed(reply['certificate'],self.witness_public)
            if (body.get('protocol')!=PROTOCOL or body.get('operation')!='read' or
                body.get('nonce')!=nonce or body.get('query_digest')!=digest(query) or
                body.get('enrollment_digest')!=self.enrollment_digest):raise Hold('signed readback mismatch')
            tip=body['tip']
            if tip is None:raise Hold('remote history absent')
            signed=_signed(tip['certificate'],self.witness_public)
            if digest(tip['certificate'])!=tip['certificate_hash'] or signed['tip_digest']!=tip['tip_digest']:
                raise Hold('retained certificate mismatch')
            for key in ('sequence','journal_ordinal','journal_digest','certificate_hash'):
                if tip[key]!=self.enrolled[key]:raise Hold('historical floor mismatch')
            return tip
        except (KeyError,TypeError,ValueError) as e:raise Hold('malformed TLS witness reply') from e
