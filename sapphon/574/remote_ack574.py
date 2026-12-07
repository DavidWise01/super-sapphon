"""SAPPHON-574 remote mTLS signed acknowledgement readback reference.

The remote journal is independently located in the test fixture but not
independently administered; no external-finality claim follows.
"""
import hashlib
import json
import secrets
import socket
import socketserver
import sqlite3
import ssl
from contextlib import closing
from pathlib import Path
from ack573 import PROTOCOL as ACK_PROTOCOL
from inventory571 import ZERO
from succession492 import Hold, canonical, certified, digest, public, verify

PROTO='SAPPHON-574-remote-acknowledgment-v1'
MAX=131072


def _nonce(value):
    return isinstance(value,str) and len(value)==64 and all(x in '0123456789abcdef' for x in value)

class RemoteAcknowledgment574:
    def __init__(self,path,operator_private,enrollment_pin,floor_tip,origin_public):
        self.path=str(Path(path));self.key=operator_private;self.operator_public=public(operator_private)
        self.enrollment_pin=enrollment_pin;self.floor_tip=floor_tip;self.origin_public=origin_public
        with closing(sqlite3.connect(self.path)) as db:
            db.execute('CREATE TABLE IF NOT EXISTS ack (sequence INTEGER PRIMARY KEY, predecessor TEXT NOT NULL, certificate BLOB NOT NULL, tip TEXT UNIQUE NOT NULL)')
            db.execute('CREATE TABLE IF NOT EXISTS reads (nonce TEXT PRIMARY KEY, request_digest TEXT NOT NULL, response BLOB NOT NULL)')
            db.commit()
        self.audit()

    def _audit(self,db):
        rows=db.execute('SELECT sequence,predecessor,certificate,tip FROM ack ORDER BY sequence').fetchall()
        previous=ZERO;last=None
        for i,(ordinal,pred,raw,tip) in enumerate(rows,1):
            try:cert=json.loads(raw)
            except (TypeError,ValueError) as e:raise Hold('unreadable original ack') from e
            body=cert.get('body',{}) if isinstance(cert,dict) else {}
            if (ordinal!=i or pred!=previous or canonical(cert)!=raw or digest(cert)!=tip or
                body.get('protocol')!=ACK_PROTOCOL or body.get('sequence')!=i or
                body.get('predecessor')!=previous or body.get('operator_public')!=self.operator_public or
                body.get('enrollment_pin')!=self.enrollment_pin or body.get('floor_tip')!=self.floor_tip or
                type(body.get('ordinal')) is not int or body['ordinal']!=i or
                not isinstance(body.get('inventory_tip'),str) or len(body['inventory_tip'])!=64 or
                body.get('previous_inventory_tip')!=(last['inventory_tip'] if last else ZERO) or
                not verify(self.operator_public,body,cert.get('signature',''))):
                raise Hold('remote acknowledgment ancestry invalid')
            last=body;previous=tip
        return {'count':len(rows),'tip':previous,'current':last,'certificates':[json.loads(r[2]) for r in rows]}

    def audit(self):
        try:
            with closing(sqlite3.connect(self.path)) as db:return self._audit(db)
        except sqlite3.DatabaseError as e:raise Hold('remote ack database unavailable') from e

    def publish(self,cert,origin_authorization):
        if not isinstance(cert,dict) or not isinstance(origin_authorization,dict):raise Hold('invalid publish')
        b=origin_authorization.get('body',{})
        if (b.get('protocol')!=PROTO or b.get('operation')!='publish' or b.get('certificate_digest')!=digest(cert)
            or not _nonce(b.get('nonce')) or not verify(self.origin_public,b,origin_authorization.get('signature',''))):
            raise Hold('invalid signed publication authorization')
        try:
            with closing(sqlite3.connect(self.path,timeout=5)) as db:
                db.execute('BEGIN IMMEDIATE');s=self._audit(db);h=cert.get('body',{})
                if (h.get('predecessor')!=s['tip'] or h.get('sequence')!=s['count']+1 or
                    h.get('protocol')!=ACK_PROTOCOL or h.get('operator_public')!=self.operator_public or
                    h.get('enrollment_pin')!=self.enrollment_pin or h.get('floor_tip')!=self.floor_tip or
                    h.get('previous_inventory_tip')!=(s['current']['inventory_tip'] if s['current'] else ZERO) or
                    h.get('ordinal')!=(s['current']['ordinal']+1 if s['current'] else 1) or
                    not verify(self.operator_public,h,cert.get('signature',''))):
                    raise Hold('remote publication predecessor invalid')
                tip=digest(cert);db.execute('INSERT INTO ack VALUES (?,?,?,?)',(h['sequence'],s['tip'],canonical(cert),tip));db.commit()
                return tip
        except sqlite3.DatabaseError as e:raise Hold('remote publication persistence failed') from e

    def respond(self,request):
        b=request.get('body',{}) if isinstance(request,dict) else {}
        if (b.get('protocol')!=PROTO or b.get('operation')!='read' or not _nonce(b.get('nonce')) or
            b.get('enrollment_pin')!=self.enrollment_pin or b.get('floor_tip')!=self.floor_tip or
            not verify(self.origin_public,b,request.get('signature',''))):
            raise Hold('invalid authenticated request')
        try:
            with closing(sqlite3.connect(self.path,timeout=5)) as db:
                db.execute('BEGIN IMMEDIATE');s=self._audit(db)
                if not s['count'] or b.get('expected_tip')!=s['tip']:raise Hold('remote acknowledgment pin differs')
                if db.execute('SELECT 1 FROM reads WHERE nonce=?',(b['nonce'],)).fetchone():raise Hold('read nonce replay')
                response=certified(self.key,{'protocol':PROTO,'nonce':b['nonce'],'request_digest':digest(request),
                    'enrollment_pin':self.enrollment_pin,'floor_tip':self.floor_tip,'count':s['count'],
                    'tip':s['tip'],'certificates':s['certificates']})
                db.execute('INSERT INTO reads VALUES (?,?,?)',(b['nonce'],digest(request),canonical(response)))
                db.commit()
                return response
        except sqlite3.DatabaseError as e:raise Hold('remote read persistence failed') from e

class _Handler(socketserver.StreamRequestHandler):
    def handle(self):
        try:
            self.request.settimeout(3);raw=self.rfile.readline(MAX+1)
            if len(raw)>MAX or not raw.endswith(b'\n'):raise Hold('invalid frame')
            message=json.loads(raw);result={'ok':True,'response':self.server.authority.respond(message)}
        except (Hold,ValueError,TypeError,KeyError,OSError,ssl.SSLError) as e:
            result={'ok':False,'error':str(e)}
        try:self.wfile.write(canonical(result)+b'\n')
        except (OSError,ssl.SSLError):pass

class AcknowledgmentServer574(socketserver.ThreadingTCPServer):
    allow_reuse_address=True;daemon_threads=True
    def __init__(self,address,authority,cert,key,client_ca):
        ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);ctx.minimum_version=ssl.TLSVersion.TLSv1_2
        ctx.verify_mode=ssl.CERT_REQUIRED
        ctx.load_cert_chain(str(cert),str(key));ctx.load_verify_locations(cafile=str(client_ca))
        self.context=ctx;self.authority=authority;super().__init__(address,_Handler)
    def get_request(self):
        sock,addr=super().get_request()
        try:return self.context.wrap_socket(sock,server_side=True),addr
        except BaseException:sock.close();raise

class AcknowledgmentClient574:
    def __init__(self,address,origin_private,operator_public,enrollment_pin,floor_tip,server_fp,ca,cert,key):
        self.address=address;self.origin=origin_private;self.operator_public=operator_public
        self.pin=enrollment_pin;self.floor=floor_tip;self.server_fp=server_fp
        self.ctx=ssl.create_default_context(cafile=str(ca));self.ctx.minimum_version=ssl.TLSVersion.TLSv1_2
        self.ctx.load_cert_chain(str(cert),str(key))
    def read(self,expected_tip,nonce=None):
        nonce=nonce or secrets.token_hex(32)
        if not _nonce(nonce):raise Hold('invalid nonce')
        req=certified(self.origin,{'protocol':PROTO,'operation':'read','nonce':nonce,'enrollment_pin':self.pin,
            'floor_tip':self.floor,'expected_tip':expected_tip})
        try:
            with socket.create_connection(self.address,timeout=3) as sock:
                with self.ctx.wrap_socket(sock,server_hostname='localhost') as tls:
                    tls.settimeout(3)
                    if hashlib.sha256(tls.getpeercert(binary_form=True)).hexdigest()!=self.server_fp:
                        raise Hold('unexpected TLS peer fingerprint')
                    tls.sendall(canonical(req)+b'\n');data=bytearray()
                    while not data.endswith(b'\n'):
                        part=tls.recv(4096)
                        if not part or len(data)+len(part)>MAX:raise Hold('truncated remote acknowledgment')
                        data.extend(part)
        except (OSError,ssl.SSLError,TimeoutError) as e:raise Hold('remote witness unavailable') from e
        try:
            envelope=json.loads(data)
            if envelope.get('ok') is not True:raise Hold('remote witness HOLD')
            cert=envelope['response'];b=cert['body'];previous=ZERO;old=None
            for i,c in enumerate(b['certificates'],1):
                h=c['body']
                if (h.get('protocol')!=ACK_PROTOCOL or h.get('sequence')!=i or h.get('ordinal')!=i or
                    h.get('predecessor')!=previous or h.get('operator_public')!=self.operator_public or
                    h.get('enrollment_pin')!=self.pin or h.get('floor_tip')!=self.floor or
                    h.get('previous_inventory_tip')!=(old['inventory_tip'] if old else ZERO) or
                    not verify(self.operator_public,h,c['signature'])):raise Hold('historical chain altered')
                previous=digest(c);old=h
            if (not verify(self.operator_public,b,cert['signature']) or b.get('protocol')!=PROTO or
                b.get('nonce')!=nonce or b.get('request_digest')!=digest(req) or
                b.get('enrollment_pin')!=self.pin or b.get('floor_tip')!=self.floor or
                b.get('tip')!=expected_tip or previous!=expected_tip or
                b.get('count')!=len(b['certificates']) or not b['certificates']):
                raise Hold('remote acknowledgment historical mismatch')
            return cert
        except (ValueError,TypeError,KeyError,IndexError) as e:raise Hold('unreadable signed response') from e
