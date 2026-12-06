"""SAPPHON-529 authenticated TCP reference for independently *deployable* custody.

Transport is application-layer Ed25519 authenticated, not TLS. Running this
on localhost or under one root is NOT independent administration. The remote
operator must protect signing key, DB, and enrollment/checkpoint floor.
"""
import json, secrets, socket, socketserver, threading
from pathlib import Path
from succession492 import Hold, certified, digest, public, canonical, ZERO
from protected508 import verify_cert
from outboard528 import Outboard528
from remote527 import TIP

REQ='SAPPHON-529-origin-request-v1'
RESP='SAPPHON-529-outboard-response-v1'
MAX_BYTES=65536

def recvline(sock):
    data=bytearray()
    while True:
        chunk=sock.recv(4096)
        if not chunk:break
        data.extend(chunk)
        if len(data)>MAX_BYTES:raise Hold('oversized message')
        if b'\n' in data:
            before,after=bytes(data).split(b'\n',1)
            if after:raise Hold('trailing unframed bytes')
            try:return json.loads(before)
            except (ValueError,UnicodeError) as exc:raise Hold('bad transport JSON') from exc
    raise Hold('truncated message')

def send(sock,item):
    blob=canonical(item)+b'\n'
    if len(blob)>MAX_BYTES:raise Hold('oversized output')
    sock.sendall(blob)

class RemoteAuthority529:
    """Independently deployable adapter; administrator independence is external."""
    def __init__(self,db_path,key,fifth_public,origin_public,retained_floor):
        self.key=key
        self.origin_public=origin_public
        self.db_path=db_path;self.fifth_public=fifth_public
        self.journal=Outboard528(db_path,key,fifth_public)
        # Floor comes from a different operator, never from the journal itself.
        if not (isinstance(retained_floor,(list,tuple)) and len(retained_floor)==2):raise Hold('missing remote enrollment floor')
        self.floor=(retained_floor[0],retained_floor[1])
        self.check_floor()

    def check_floor(self,journal=None):
        seq,tip=(journal or self.journal).audit()
        fseq,ftip=self.floor
        if type(fseq) is not int or fseq<0 or not isinstance(ftip,str) or len(ftip)!=64:raise Hold('invalid remote floor')
        if seq<fseq or (seq==fseq and tip!=ftip):raise Hold('remote journal rolled below retained floor')
        # Cannot prove prefix for seq>floor from a tip-only ledger; caller must retain
        # exact head at enrollment. Refuse advancing without explicit re-enrollment.
        if seq>fseq:raise Hold('unacknowledged advancement beyond enrolled floor')
        return seq,tip

    def respond(self,request):
        if not isinstance(request,dict):raise Hold('missing signed origin request')
        body=request.get('body')
        if not isinstance(body,dict):raise Hold('invalid origin body')
        verify_cert(request,self.origin_public,body)
        if body.get('protocol')!=REQ or body.get('op') not in ('observe','admit') or not isinstance(body.get('nonce'),str) or len(body['nonce'])!=64:raise Hold('invalid signed challenge')
        # A fresh per-request SQLite connection avoids cross-thread DB sharing.
        journal=Outboard528(self.db_path,self.key,self.fifth_public)
        try:return self._respond_with_journal(request,body,journal)
        finally:journal.db.close()

    def _respond_with_journal(self,request,body,journal):
        self.check_floor(journal)
        if body['op']=='observe':
            # Explicit enrollment is needed after every observed advancement.
            # Do not allow the remote origin to dictate a new retained floor.
            raise Hold('observation requires remote operator enrollment')
        original=body.get('original')
        seq,tip=journal.admit(original,public(self.key))
        return certified(self.key,{'protocol':RESP,'nonce':body['nonce'],'request_digest':digest(request),'sequence':seq,'tip':tip})

class _Handler(socketserver.BaseRequestHandler):
    def handle(self):
        try:
            self.request.settimeout(3)
            out=self.server.authority.respond(recvline(self.request))
            send(self.request,{'ok':True,'receipt':out})
        except (Hold,TimeoutError,OSError,ValueError) as exc:
            try:send(self.request,{'ok':False,'error':str(exc)})
            except (OSError,Hold):pass

class RemoteServer529(socketserver.ThreadingTCPServer):
    allow_reuse_address=True
    daemon_threads=True
    def __init__(self,addr,authority):
        super().__init__(addr,_Handler);self.authority=authority

class RemoteClient529:
    def __init__(self,addr,origin_key,pinned_remote_public,timeout=2):
        self.addr=addr;self.origin_key=origin_key;self.pinned_remote_public=pinned_remote_public;self.timeout=timeout
    def admit(self,original,nonce=None):
        nonce=nonce or secrets.token_hex(32)
        request=certified(self.origin_key,{'protocol':REQ,'op':'admit','original':original,'nonce':nonce})
        try:
            with socket.create_connection(self.addr,timeout=self.timeout) as s:
                s.settimeout(self.timeout);send(s,request);response=recvline(s)
        except (OSError,TimeoutError) as exc:raise Hold('remote unavailable') from exc
        if not isinstance(response,dict) or response.get('ok') is not True:raise Hold('remote refused admission')
        cert=response.get('receipt');b=cert.get('body') if isinstance(cert,dict) else None
        if not isinstance(b,dict):raise Hold('missing remote attestation')
        verify_cert(cert,self.pinned_remote_public,b)
        if b.get('protocol')!=RESP or b.get('nonce')!=nonce or b.get('request_digest')!=digest(request):raise Hold('remote replay or substituted request')
        original_body=original.get('body',{}) if isinstance(original,dict) else {}
        if b.get('sequence')!=original_body.get('sequence') or b.get('tip')!=original_body.get('tip'):raise Hold('remote attested a different head')
        return cert