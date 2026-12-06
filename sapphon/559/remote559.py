"""SAPPHON-559: mTLS remote reference preserving the SAPPHON-558 out-of-band pin.

A loopback or self-managed remote server does NOT prove independent administration.
The verifier must receive its enrollment pin and TLS CA outside origin control.
"""
import json
import secrets
import socket
import socketserver
import ssl
from pathlib import Path
from custody558 import FrozenEnrollment558
from detached557 import DetachedOperator557, signed_challenge
from succession492 import Hold, certified, canonical, digest, public, verify

PROTO='SAPPHON-559-remote-custodian-v1'
MAX=65536

class Custodian559:
    def __init__(self, enrollment_path, pinned_digest, domain, database, operator_private):
        self.enrollment=FrozenEnrollment558(enrollment_path,pinned_digest,domain)
        b=self.enrollment.read()['body']
        if public(operator_private)!=b['operator_public']:
            raise Hold('remote operator identity mismatch')
        self.operator=DetachedOperator557(database,operator_private,b['operator_public'],b['original_tip'],b['origin_public'])
        self.operator_private=operator_private
        self.body=b
        self.pin=pinned_digest
        if self.operator.audit() is None:raise Hold('historical checkpoint absent')

    def respond(self, signed_request):
        b=signed_request.get('body',{}) if isinstance(signed_request,dict) else {}
        nonce=b.get('nonce') if isinstance(b,dict) else None
        if (not isinstance(b,dict) or set(b)!={'protocol','nonce','pin','historical_tip'} or set(signed_request)!={'body','signature','inner'} or
            b['protocol']!=PROTO or not isinstance(nonce,str) or len(nonce)!=64 or
            any(c not in '0123456789abcdef' for c in nonce) or b['pin']!=self.pin or
            b['historical_tip']!=self.body['original_tip'] or
            not verify(self.body['origin_public'],b,signed_request.get('signature',''))):
            raise Hold('unrecognized authenticated historical request')
        self.enrollment.read()  # Catch replacement before granting challenge.
        inner=signed_request['inner']
        if (not isinstance(inner,dict) or inner.get('body',{}).get('nonce')!=nonce or
            inner.get('body',{}).get('expected_tip')!=self.body['original_tip'] or
            not verify(self.body['origin_public'],inner.get('body',{}),inner.get('signature',''))):
            raise Hold('inner challenge mismatch')
        cert=self.operator.challenge(inner)
        self.enrollment.read()
        return certified(self.operator_private,{'protocol':PROTO,'nonce':nonce,'request_digest':digest(signed_request),
            'enrollment_digest':self.pin,'historical_tip':self.body['original_tip'],
            'original_certificate':cert['body']['original_certificate'],'receipt_digest':digest(cert)})


class Handler559(socketserver.StreamRequestHandler):
    def handle(self):
        try:
            self.request.settimeout(3)
            raw=self.rfile.readline(MAX+1)
            if len(raw)>MAX or not raw.endswith(b'\n'):raise Hold('invalid mTLS request frame')
            result={'ok':True,'response':self.server.authority.respond(json.loads(raw))}
        except (Hold,KeyError,ValueError,TypeError) as e:result={'ok':False,'error':str(e)}
        try:self.wfile.write(canonical(result)+b'\n')
        except (OSError,ssl.SSLError):pass

class CustodianServer559(socketserver.ThreadingTCPServer):
    allow_reuse_address=True
    daemon_threads=True
    def __init__(self,address,authority,cert,key,client_ca):
        ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version=ssl.TLSVersion.TLSv1_2
        ctx.verify_mode=ssl.CERT_REQUIRED
        ctx.load_cert_chain(str(cert),str(key));ctx.load_verify_locations(cafile=str(client_ca))
        self.context=ctx;self.authority=authority
        super().__init__(address,Handler559)
    def get_request(self):
        sock,addr=super().get_request()
        try:return self.context.wrap_socket(sock,server_side=True),addr
        except BaseException:sock.close();raise

class CustodianClient559:
    def __init__(self,address,origin_private,enrollment_certificate,pin,domain,ca,cert,key):
        self.address=address;self.origin=origin_private
        self.enrollment=enrollment_certificate;self.pin=pin;self.domain=domain
        if digest(enrollment_certificate)!=pin:raise Hold('out-of-band pin mismatch')
        record=enrollment_certificate.get('body',{})
        if record.get('domain')!=domain or record.get('origin_public')!=public(origin_private):
            raise Hold('wrong origin or domain')
        if not verify(record.get('operator_public',''),record,enrollment_certificate.get('signature','')):
            raise Hold('invalid operator enrollment signature')
        self.body=record
        self.ctx=ssl.create_default_context(cafile=str(ca));self.ctx.minimum_version=ssl.TLSVersion.TLSv1_2
        self.ctx.load_cert_chain(str(cert),str(key))
    def read(self,nonce=None,local_history=None):
        nonce=nonce or secrets.token_hex(32)
        if not isinstance(nonce,str) or len(nonce)!=64 or any(c not in '0123456789abcdef' for c in nonce):
            raise Hold('invalid challenge nonce')
        request=certified(self.origin,{'protocol':PROTO,'nonce':nonce,'pin':self.pin,'historical_tip':self.body['original_tip']})
        # Pass exact signed 557 challenge as separate field. It remains bound to nonce and tip.
        request['inner']=signed_challenge(self.origin,nonce,self.body['original_tip'])
        try:
            with socket.create_connection(self.address,timeout=3) as sock:
                with self.ctx.wrap_socket(sock,server_hostname='localhost') as tls:
                    tls.settimeout(3);tls.sendall(canonical(request)+b'\n')
                    response=bytearray()
                    while not response.endswith(b'\n'):
                        part=tls.recv(4096)
                        if not part or len(response)+len(part)>MAX:raise Hold('invalid remote response')
                        response.extend(part)
        except (OSError,ssl.SSLError,TimeoutError) as e:raise Hold('remote custodian unreachable') from e
        try:
            envelope=json.loads(response)
            if envelope.get('ok') is not True:raise Hold('remote custodian refused readback')
            cert=envelope['response'];b=cert['body'];original=b['original_certificate']
            if (not verify(self.body['operator_public'],b,cert['signature']) or
                b.get('protocol')!=PROTO or b.get('nonce')!=nonce or
                b.get('request_digest')!=digest(request) or b.get('enrollment_digest')!=self.pin or
                b.get('historical_tip')!=self.body['original_tip'] or
                digest(original)!=self.body['original_tip'] or
                original!=self.body['original_certificate'] or
                not verify(self.body['operator_public'],original.get('body',{}),original.get('signature',''))):
                raise Hold('historical receipt mismatch')
            if local_history is not None and digest(local_history)!=self.body['original_tip']:
                raise Hold('origin history replaced')
            return cert
        except (ValueError,KeyError,TypeError) as e:raise Hold('unreadable remote response') from e
