"""SAPPHON-550: cert-fingerprint pinned mTLS succession reference.
A same-administrator local test, NOT independent historical finality.
"""
import json, hashlib, sqlite3, socket, ssl, secrets, threading
from contextlib import contextmanager
from pathlib import Path
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from succession492 import Hold, canonical, digest, sign, verify, public, ZERO
from service548 import check_certificate
from live549 import PinnedClient549
from live547 import PROTOCOL as EPOCH_PROTOCOL, MAX
from handoff532 import _signed

def fingerprint(cert_path):
    data=Path(cert_path).read_bytes()
    cert=x509.load_pem_x509_certificate(data)
    return hashlib.sha256(cert.public_bytes(serialization.Encoding.DER)).hexdigest()

def enrollment(operator_key, previous, next_fp, service_transition, remote_tip):
    check_certificate(service_transition, previous['service'], public(operator_key), remote_tip)
    if len(next_fp)!=64 or next_fp==previous['tls_fp']:raise Hold('transport fingerprint unchanged')
    body={'protocol':'SAPPHON-550-tls-v1','epoch':previous['epoch']+1,
          'previous':previous['tip'],'old_tls_fp':previous['tls_fp'],
          'new_tls_fp':next_fp,'old_service_public':previous['service']['public'],
          'new_service_public':service_transition['body']['new_public'],
          'service_transition_digest':digest(service_transition),'remote_epoch_tip':remote_tip}
    return {'body':body,'operator_signature':sign(operator_key,body)}

def verify_enrollment(cert, previous, transition, operator_public, remote_tip):
    if not isinstance(cert,dict) or set(cert)!={'body','operator_signature'}:raise Hold('tls enrollment schema')
    b=cert['body']
    expected={'protocol':'SAPPHON-550-tls-v1','epoch':previous['epoch']+1,
              'previous':previous['tip'],'old_tls_fp':previous['tls_fp'],
              'new_tls_fp':b.get('new_tls_fp'),'old_service_public':previous['service']['public'],
              'new_service_public':transition['body']['new_public'],
              'service_transition_digest':digest(transition),'remote_epoch_tip':remote_tip}
    check_certificate(transition,previous['service'],operator_public,remote_tip)
    if b!=expected or not isinstance(b['new_tls_fp'],str) or len(b['new_tls_fp'])!=64 or b['new_tls_fp']==b['old_tls_fp'] or any(c not in '0123456789abcdef' for c in b['new_tls_fp']):raise Hold('tls enrollment ancestry')
    if not verify(operator_public,b,cert['operator_signature']):raise Hold('tls enrollment operator signature')
    return {'epoch':b['epoch'],'tip':digest(cert),'tls_fp':b['new_tls_fp'],
            'service':{'epoch':transition['body']['epoch'],'tip':digest(transition),'public':transition['body']['new_public']}}

class TLSLedger550:
    """Two-step non-atomic local ledger; exact signed-enrollment recovery only."""
    def __init__(self,path,genesis_fp,genesis_service,operator_public,remote_tip):
        self.path=Path(path);self.operator=operator_public;self.remote_tip=remote_tip
        self.genesis={'epoch':0,'tip':ZERO,'tls_fp':genesis_fp,
                      'service':{'epoch':0,'tip':ZERO,'public':genesis_service}}
        self.lock=threading.RLock()
        with self._db() as db:db.execute('CREATE TABLE IF NOT EXISTS changes (epoch INTEGER PRIMARY KEY, receipt TEXT NOT NULL, service_proof TEXT NOT NULL)')
        self.audit()
    @contextmanager
    def _db(self):
        db=sqlite3.connect(self.path,timeout=5)
        try:
            db.execute('PRAGMA synchronous=FULL')
            yield db
            db.commit()
        except BaseException:
            db.rollback()
            raise
        finally:db.close()
    def audit(self):
        with self.lock:
            state=self.genesis.copy()
            with self._db() as db:
                for epoch,receipt,proof in db.execute('SELECT epoch,receipt,service_proof FROM changes ORDER BY epoch'):
                    try:en=json.loads(receipt);tr=json.loads(proof)
                    except (ValueError,TypeError) as e:raise Hold('invalid enrollment json') from e
                    if canonical(en).decode()!=receipt or canonical(tr).decode()!=proof or epoch!=state['epoch']+1:raise Hold('noncanonical or missing tls epoch')
                    state=verify_enrollment(en,state,tr,self.operator,self.remote_tip)
            return state
    def rotate(self,cert,key,en,transition,server):
        # Check the certificate/private-key pair by loading a fresh TLS context first.
        ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);ctx.minimum_version=ssl.TLSVersion.TLSv1_2
        ctx.verify_mode=ssl.CERT_REQUIRED;ctx.load_cert_chain(str(cert),str(key))
        ctx.load_verify_locations(cafile=str(server.client_ca_path))
        with self.lock:
            old=self.audit()
            next_state=verify_enrollment(en,old,transition,self.operator,self.remote_tip)
            if fingerprint(cert)!=next_state['tls_fp']:raise Hold('tls certificate fingerprint mismatch')
            with self._db() as db:
                db.execute('BEGIN IMMEDIATE')
                if self.audit()!=old:raise Hold('tls history changed')
                db.execute('INSERT INTO changes VALUES(?,?,?)',(next_state['epoch'],canonical(en).decode(),canonical(transition).decode()))
            # Crash between database commit and context change requires explicit activation.
            # Fail closed until the caller activates the audited certificate and matching signer.
            server.context=ctx
            return next_state
    def activate(self,cert,key,server):
        state=self.audit()
        if fingerprint(cert)!=state['tls_fp']:raise Hold('tls restart certificate not enrolled')
        ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);ctx.minimum_version=ssl.TLSVersion.TLSv1_2
        ctx.verify_mode=ssl.CERT_REQUIRED;ctx.load_cert_chain(str(cert),str(key));ctx.load_verify_locations(cafile=str(server.client_ca_path))
        server.context=ctx
        return state

class PinnedTLSClient550(PinnedClient549):
    def __init__(self,*args,tls_fp,**kwargs):
        super().__init__(*args,**kwargs);self.tls_fp=tls_fp
    def adopt_pair(self,service_transition,tls_enrollment,remote_tip):
        prior={'epoch':0,'tip':ZERO,'tls_fp':self.tls_fp,'service':self.expected.copy()}
        state=verify_enrollment(tls_enrollment,prior,service_transition,self.operator,remote_tip)
        self.expected=state['service'];self.tls_fp=state['tls_fp']
        return state
    def _request(self,op,cert=None,nonce=None):
        nonce=nonce or secrets.token_hex(32)
        q={'protocol':EPOCH_PROTOCOL,'op':op,'nonce':nonce,'cert':cert}
        try:
            with socket.create_connection(self.address,timeout=3) as sock:
                sock.settimeout(3)
                with self.ctx.wrap_socket(sock,server_hostname=self.hostname) as tls:
                    peer=hashlib.sha256(tls.getpeercert(binary_form=True)).hexdigest()
                    if peer!=self.tls_fp:raise Hold('unapproved TLS certificate')
                    tls.sendall(canonical(q)+b'\n');wire=b''
                    while not wire.endswith(b'\n'):
                        part=tls.recv(4096)
                        if not part or len(wire)+len(part)>MAX:raise Hold('bad remote response')
                        wire+=part
        except (OSError,ssl.SSLError,TimeoutError) as e:raise Hold('mTLS service unavailable') from e
        try:
            response=json.loads(wire)
            if response.get('ok') is not True:raise Hold(response.get('error','remote HOLD'))
            body=_signed(response['certificate'],self.expected['public'])
            if set(body)!={'protocol','op','nonce','query_digest','state'} or body['protocol']!=EPOCH_PROTOCOL or body['op']!=op or body['nonce']!=nonce or body['query_digest']!=digest(q):raise Hold('signed response mismatch')
            return body['state']
        except (KeyError,TypeError,ValueError) as e:raise Hold('invalid remote response') from e