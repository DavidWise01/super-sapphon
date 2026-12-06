"""SAPPHON-530 mTLS transport and externally signed enrollment reference.

An independent operator MUST hold the enrollment key and floor outside the
originating machine. This module cannot prove independent administration.
"""
import json
import socket
import socketserver
import ssl
from pathlib import Path
from succession492 import Hold, certified, digest, public
from protected508 import verify_cert
from remote529 import RemoteAuthority529, RemoteClient529, _Handler, REQ, RESP, recvline, send

ENROLL = 'SAPPHON-530-external-enrollment-v1'


def signed_enrollment(operator_key, remote_public, fifth_public, origin_public, sequence, tip):
    if type(sequence) is not int or sequence < 0 or not isinstance(tip,str) or len(tip)!=64:
        raise Hold('invalid historical enrollment head')
    return certified(operator_key, {'protocol':ENROLL,'remote_public':remote_public,
        'fifth_public':fifth_public,'origin_public':origin_public,'sequence':sequence,'tip':tip})


def verify_enrollment(document, pinned_operator_public, remote_public, fifth_public, origin_public):
    body = document.get('body') if isinstance(document, dict) else None
    if not isinstance(body,dict): raise Hold('missing signed external enrollment')
    verify_cert(document, pinned_operator_public, body)
    if set(body) != {'protocol','remote_public','fifth_public','origin_public','sequence','tip'} or body['protocol'] != ENROLL:
        raise Hold('invalid enrollment schema')
    if (body['remote_public'],body['fifth_public'],body['origin_public']) != (remote_public,fifth_public,origin_public):
        raise Hold('enrollment key mismatch')
    n,tip = body['sequence'],body['tip']
    if type(n) is not int or n<0 or not isinstance(tip,str) or len(tip)!=64:
        raise Hold('invalid signed historical floor')
    return n,tip


class EnrolledAuthority530(RemoteAuthority529):
    def __init__(self, db_path, key, fifth_public, origin_public, enrollment, operator_public):
        floor = verify_enrollment(enrollment, operator_public, public(key), fifth_public, origin_public)
        self.enrollment_digest = digest(enrollment)
        super().__init__(db_path,key,fifth_public,origin_public,floor)


class _TLSHandler(_Handler):
    pass


class MutualTLSServer530(socketserver.ThreadingTCPServer):
    allow_reuse_address=True
    daemon_threads=True
    def __init__(self, address, authority, certificate, private_key, client_ca):
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.verify_mode = ssl.CERT_REQUIRED
        context.load_cert_chain(str(certificate),str(private_key))
        context.load_verify_locations(cafile=str(client_ca))
        self.context=context
        super().__init__(address,_TLSHandler)
        self.authority=authority
    def get_request(self):
        sock, addr=super().get_request()
        try:
            secure=self.context.wrap_socket(sock,server_side=True)
            return secure, addr
        except BaseException:
            sock.close()
            raise


class MutualTLSClient530(RemoteClient529):
    def __init__(self, address, origin_key, pinned_remote_public, server_ca,
                 client_certificate, client_private_key, hostname, timeout=2):
        super().__init__(address,origin_key,pinned_remote_public,timeout)
        self.hostname=hostname
        context=ssl.create_default_context(ssl.Purpose.SERVER_AUTH,cafile=str(server_ca))
        context.minimum_version=ssl.TLSVersion.TLSv1_2
        context.check_hostname=True
        context.verify_mode=ssl.CERT_REQUIRED
        context.load_cert_chain(str(client_certificate),str(client_private_key))
        self.context=context
    def admit(self, original, nonce=None):
        # Equivalent request-body checks to 529, but entirely inside mTLS.
        import secrets
        nonce=nonce or secrets.token_hex(32)
        request=certified(self.origin_key,{'protocol':REQ,'op':'admit','original':original,'nonce':nonce})
        try:
            with socket.create_connection(self.addr, timeout=self.timeout) as sock:
                sock.settimeout(self.timeout)
                with self.context.wrap_socket(sock,server_hostname=self.hostname) as secure:
                    send(secure,request)
                    reply=recvline(secure)
        except (ssl.SSLError,OSError,TimeoutError) as exc:
            raise Hold('authenticated encrypted transport unavailable') from exc
        if not isinstance(reply,dict) or reply.get('ok') is not True:
            raise Hold('remote refused admission')
        cert=reply.get('receipt'); body=cert.get('body') if isinstance(cert,dict) else None
        if not isinstance(body,dict):raise Hold('missing signed remote attestation')
        verify_cert(cert,self.pinned_remote_public,body)
        if body.get('protocol')!=RESP or body.get('nonce')!=nonce or body.get('request_digest')!=digest(request):
            raise Hold('remote response substitution or replay')
        b=original.get('body',{}) if isinstance(original,dict) else {}
        if body.get('sequence')!=b.get('sequence') or body.get('tip')!=b.get('tip'):
            raise Hold('remote checkpoint differs from supplied original')
        return cert
