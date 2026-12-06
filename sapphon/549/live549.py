"""SAPPHON-549: live mTLS response signing-key rollover reference.

Service key succession from 548 is connected to 547's live mTLS responder.
No claim of independent administration or TLS certificate rotation.
"""
import json, secrets, socket, ssl, sqlite3
from succession492 import Hold, certified, digest, canonical, verify, ZERO
from succession545 import _hex
from handoff532 import _signed
from live547 import PROTOCOL as EPOCH_PROTOCOL, MAX, RemoteTLSServer547
from service548 import check_certificate, PROTOCOL as KEY_PROTOCOL

class RotatingResponder549:
    """Drop-in 547 TLS authority; serialize service-key change with response issuance."""
    def __init__(self, epoch_authority, service_keys):
        self.epoch=epoch_authority
        self.keys=service_keys
        self.lock=service_keys.lock

    def respond(self, query):
        with self.lock:
            # Audit full service-chain before signing any response.
            try: identity=self.keys.audit()
            except sqlite3.Error as exc: raise Hold("service key ledger unavailable") from exc
            if not isinstance(query,dict) or set(query)!={'protocol','op','nonce','cert'} or query['protocol']!=EPOCH_PROTOCOL or not _hex(query['nonce']):
                raise Hold('remote request invalid')
            if query['op'] not in ('read','rotate'):raise Hold('remote operation forbidden')
            state=self.epoch._accept(query['cert']) if query['op']=='rotate' else self.epoch.audit()
            # A change to the epoch floor invalidates 548's strict frozen-floor
            # service-key ledger; fail closed rather than sign new history.
            try: current=self.keys.audit()
            except sqlite3.Error as exc: raise Hold("service key ledger unavailable") from exc
            if current!=identity:raise Hold('service key highwater changed')
            return certified(self.keys.active,{
                'protocol':EPOCH_PROTOCOL,'op':query['op'],'nonce':query['nonce'],
                'query_digest':digest(query),'state':state})

    def rotate_service_key(self,new_private,operator_private,nonce,interrupt=None):
        with self.lock:return self.keys.rotate(new_private,operator_private,nonce,interrupt)

    def recover_service_key(self,new_private):
        with self.lock:return self.keys.recover_one(new_private)

class PinnedClient549:
    """mTLS client with explicit, immutably pinned expected service-key state.

    A key is adopted only after triple-signed cross-key proof validation.
    A signed new-key response alone never updates the enrollment.
    """
    def __init__(self,address,genesis_public,operator_public,service_public,ca,cert,key,hostname='localhost'):
        self.address=address;self.genesis=genesis_public;self.operator=operator_public
        self.expected={'epoch':0,'tip':ZERO,'public':service_public}
        self.hostname=hostname
        self.ctx=ssl.create_default_context(ssl.Purpose.SERVER_AUTH,cafile=str(ca))
        self.ctx.minimum_version=ssl.TLSVersion.TLSv1_2
        self.ctx.load_cert_chain(str(cert),str(key))

    def adopt(self,certificate,remote_epoch_tip):
        previous={**self.expected,'remote_epoch_tip':remote_epoch_tip}
        body=check_certificate(certificate,previous,self.operator,remote_epoch_tip)
        self.expected={'epoch':body['epoch'],'tip':digest(certificate),'public':body['new_public']}
        return dict(self.expected)

    def _request(self,op,cert=None,nonce=None):
        nonce=nonce or secrets.token_hex(32)
        if not _hex(nonce):raise Hold('invalid challenge nonce')
        q={'protocol':EPOCH_PROTOCOL,'op':op,'nonce':nonce,'cert':cert}
        try:
            with socket.create_connection(self.address,timeout=3) as s:
                s.settimeout(3)
                with self.ctx.wrap_socket(s,server_hostname=self.hostname) as tls:
                    tls.sendall(canonical(q)+b'\n');wire=b''
                    while not wire.endswith(b'\n'):
                        part=tls.recv(4096)
                        if not part or len(wire)+len(part)>MAX:raise Hold('invalid remote frame')
                        wire+=part
        except (OSError,ssl.SSLError,TimeoutError) as e:raise Hold('remote mTLS service unavailable') from e
        try:
            response=json.loads(wire)
            if response.get('ok') is not True:raise Hold(response.get('error','remote HOLD'))
            body=_signed(response['certificate'],self.expected['public'])
            if set(body)!={'protocol','op','nonce','query_digest','state'} or body['protocol']!=EPOCH_PROTOCOL or body['op']!=op or body['nonce']!=nonce or body['query_digest']!=digest(q):raise Hold('signed response challenge mismatch')
            state=body['state']
            if not isinstance(state,dict) or set(state)!={'epoch','tip','public'} or type(state['epoch']) is not int or state['epoch']<0 or not _hex(state['tip']) or not _hex(state['public']):raise Hold('signed response state invalid')
            if state['epoch']==0 and (state['tip']!=ZERO or state['public']!=self.genesis):raise Hold('remote epoch genesis substitution')
            return state
        except (KeyError,TypeError,ValueError) as e:raise Hold('invalid remote response') from e
    def read(self):return self._request('read')
    def rotate(self,certificate):return self._request('rotate',certificate)
