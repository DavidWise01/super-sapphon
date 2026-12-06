"""SAPPHON-547: remote mTLS epoch transition consumption and reconciliation.

Local integration reference. The remote process uses a separate SQLite file and
signature key, but the test machine is one administrator. No independent finality.
"""
import json
import secrets
import socket
import sqlite3
import ssl
import threading
from pathlib import Path
from succession492 import Hold, ZERO, certified, digest, public, canonical
from succession545 import _hex, _verify_transition
from epoch546 import EpochGate546, RetainedEpoch546
from guard544 import TLSServer544
from handoff532 import _signed

PROTOCOL='SAPPHON-547-remote-epoch-v1'
MAX=128*1024

class RemoteEpochAuthority547:
    def __init__(self, path, private, genesis_public, operator_public):
        self.path=Path(path);self.private=private;self.identity=public(private)
        self.genesis=genesis_public;self.operator=operator_public
        self.lock=threading.RLock()
        self.audit()

    def _connect(self):
        db=sqlite3.connect(str(self.path),timeout=10,isolation_level=None)
        db.execute('PRAGMA synchronous=FULL')
        db.execute('PRAGMA journal_mode=DELETE')
        db.execute('CREATE TABLE IF NOT EXISTS epochs (epoch INTEGER PRIMARY KEY, previous TEXT NOT NULL, tip TEXT NOT NULL, certificate TEXT NOT NULL)')
        return db

    def _audit(self,db):
        old=self.genesis;tip=ZERO;epoch=0;nonces=set();seen={old}
        for n,prev,newtip,raw in db.execute('SELECT epoch,previous,tip,certificate FROM epochs ORDER BY epoch'):
            try:cert=json.loads(raw)
            except (TypeError, ValueError) as e:raise Hold('invalid remote epoch encoding') from e
            if raw!=canonical(cert).decode():raise Hold('noncanonical remote epoch')
            body=_verify_transition(cert,old,cert.get('body',{}).get('new_public'),self.operator)
            if (type(n) is not int or n!=epoch+1 or body['epoch']!=n or prev!=tip or body['previous']!=tip
                or body['historical_floor']!=tip or newtip!=digest(cert) or body['nonce'] in nonces
                or body['new_public'] in seen):raise Hold('remote epoch ancestry mismatch')
            nonces.add(body['nonce']);seen.add(body['new_public']);old=body['new_public'];epoch=n;tip=newtip
        return {'epoch':epoch,'tip':tip,'public':old}

    def audit(self):
        with self.lock:
            db=self._connect()
            try:return self._audit(db)
            finally:db.close()

    def _accept(self,cert):
        if not isinstance(cert,dict):raise Hold('missing transition')
        db=self._connect()
        try:
            db.execute('BEGIN IMMEDIATE')
            s=self._audit(db);b=cert.get('body',{})
            _verify_transition(cert,s['public'],b.get('new_public'),self.operator)
            if (b['epoch']!=s['epoch']+1 or b['previous']!=s['tip'] or b['historical_floor']!=s['tip']):
                raise Hold('stale remote epoch transition')
            tip=digest(cert)
            db.execute('INSERT INTO epochs VALUES(?,?,?,?)',(b['epoch'],s['tip'],tip,canonical(cert).decode()))
            # Reaudit candidate within the same transaction; invalid duplicate nonce
            # or recycled historical key must never become a durable remote row.
            if self._audit(db)['tip']!=tip:raise Hold('invalid candidate remote tip')
            db.execute('COMMIT')
            return self._audit(db)
        except BaseException:
            if db.in_transaction:db.execute('ROLLBACK')
            raise
        finally:db.close()

    def respond(self,query):
        if not isinstance(query,dict) or set(query)!={'protocol','op','nonce','cert'} or query['protocol']!=PROTOCOL or not _hex(query['nonce']):
            raise Hold('remote request invalid')
        if query['op'] not in ('read','rotate'):raise Hold('remote operation forbidden')
        with self.lock:
            state=self._accept(query['cert']) if query['op']=='rotate' else self.audit()
            body={'protocol':PROTOCOL,'op':query['op'],'nonce':query['nonce'],
                  'query_digest':digest(query),'state':state}
            return certified(self.private,body)

class RemoteTLSClient547:
    def __init__(self,address,remote_public,genesis_public,operator_public,ca,cert,key,hostname='localhost'):
        self.address=address;self.remote_public=remote_public;self.genesis=genesis_public;self.operator=operator_public
        self.hostname=hostname
        self.ctx=ssl.create_default_context(ssl.Purpose.SERVER_AUTH,cafile=str(ca))
        self.ctx.minimum_version=ssl.TLSVersion.TLSv1_2
        self.ctx.load_cert_chain(str(cert),str(key))

    def _request(self,op,cert=None,nonce=None):
        nonce=nonce or secrets.token_hex(32)
        if not _hex(nonce):raise Hold('invalid challenge nonce')
        q={'protocol':PROTOCOL,'op':op,'nonce':nonce,'cert':cert}
        try:
            with socket.create_connection(self.address,timeout=3) as s:
                s.settimeout(3)
                with self.ctx.wrap_socket(s,server_hostname=self.hostname) as tls:
                    tls.sendall(canonical(q)+b'\n')
                    raw=b''
                    while not raw.endswith(b'\n'):
                        part=tls.recv(4096)
                        if not part or len(raw)+len(part)>MAX:raise Hold('remote frame invalid')
                        raw+=part
        except (OSError,ssl.SSLError,TimeoutError) as e:raise Hold('remote mTLS service unavailable') from e
        try:
            response=json.loads(raw)
            if response.get('ok') is not True:raise Hold(response.get('error','remote HOLD'))
            body=_signed(response['certificate'],self.remote_public)
            if set(body)!={'protocol','op','nonce','query_digest','state'} or body['protocol']!=PROTOCOL or body['op']!=op or body['nonce']!=nonce or body['query_digest']!=digest(q):
                raise Hold('remote response binding mismatch')
            st=body['state']
            if (set(st)!={'epoch','tip','public'} or type(st['epoch']) is not int or st['epoch']<0 or not _hex(st['tip']) or not _hex(st['public'])):raise Hold('invalid remote state')
            if st['epoch']==0 and (st['tip']!=ZERO or st['public']!=self.genesis):raise Hold('changed remote genesis')
            return st
        except (ValueError,TypeError,KeyError) as e:raise Hold('malformed remote reply') from e
    def read(self):return self._request('read')
    def rotate(self,cert):return self._request('rotate',cert)

class _Handler(__import__('socketserver').StreamRequestHandler):
    def handle(self):
        try:
            self.request.settimeout(3)
            wire=self.rfile.readline(MAX+1)
            if not wire or len(wire)>MAX or not wire.endswith(b'\n'):raise Hold('invalid frame')
            q=json.loads(wire)
            cert=self.server.authority.respond(q)
            r={'ok':True,'certificate':cert}
        except (Hold,ValueError,TypeError,KeyError) as e:r={'ok':False,'error':str(e)}
        self.wfile.write(canonical(r)+b'\n')

class RemoteTLSServer547(TLSServer544):
    def __init__(self,address,authority,server_cert,server_key,client_ca):
        super().__init__(address,authority,server_cert,server_key,client_ca)
        self.RequestHandlerClass=_Handler

class LiveEpochGate547(EpochGate546):
    """Local 546 transactions followed by remote consumption, then explicit reconciliation.

    The remote service can be behind local by exactly one interrupted rotation.
    It is never silently repaired. Local + remote are not atomic.
    """
    def __init__(self,origin_path,retained_path,genesis_public,operator_public,readback,pinned_readback_digest,remote):
        self.remote=remote
        super().__init__(origin_path,retained_path,genesis_public,operator_public,readback,pinned_readback_digest)
        self.check()
    def check(self):
        local=super().check()
        if self.remote.read()!=local:raise Hold('remote epoch highwater mismatch')
        return local
    def rotate(self,old_private,new_private,operator_private,nonce):
        # Reuse verified local state and transaction semantics from 546.
        # Override only the post-commit check that now includes remote highwater.
        pre=self.check()
        local_check=self.check
        self.check=super().check
        try:
            state=super().rotate(old_private,new_private,operator_private,nonce)
        finally:self.check=local_check
        raw=self.origin.db.execute('SELECT receipt FROM transitions WHERE epoch=?',(state['epoch'],)).fetchone()
        cert=json.loads(raw[0]);remote_state=self.remote.rotate(cert)
        if remote_state!=state:raise Hold('remote persisted different epoch')
        return self.check()
    def recover_remote_one(self):
        local=super().check();remote=self.remote.read()
        if remote==local:return {'recovered':False,'state':local}
        if local['epoch']!=remote['epoch']+1:raise Hold('remote recovery beyond one epoch')
        raw=self.origin.db.execute('SELECT receipt FROM transitions WHERE epoch=?',(local['epoch'],)).fetchone()
        if not raw:raise Hold('missing original epoch receipt')
        cert=json.loads(raw[0]);b=cert['body']
        if b['previous']!=remote['tip'] or b['old_public']!=remote['public']:raise Hold('remote recovery predecessor mismatch')
        if self.remote.rotate(cert)!=local:raise Hold('remote recovery changed certificate')
        return {'recovered':True,'state':self.check()}