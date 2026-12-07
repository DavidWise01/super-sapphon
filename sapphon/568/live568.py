"""SAPPHON-568 live mTLS client consumption, fail-closed across a process exit.

One-use local reservation precedes remote request. A remote-consumed/local-PENDING
interruption cannot be healed without authentic, separately retained receipt evidence.
No cross-host atomicity or independent administration is asserted.
"""
import hashlib, json, secrets, socket, ssl
from succession492 import Hold, canonical, certified, digest, verify
from detached557 import signed_challenge
from remote559 import PROTO, MAX
from live566 import InventoryClient566, FLOOR_PROTO
from consume567 import FloorConsumption567

class LiveConsumption568(InventoryClient566):
    def __init__(self,*args,consumption_path,**kwargs):
        super().__init__(*args,**kwargs)
        self.journal=FloorConsumption567(consumption_path,self.body['operator_public'],
            self.expected_floor_tip,self.expected_inventory_digest,self.pin)

    def _request(self,nonce):
        if not isinstance(nonce,str) or len(nonce)!=64 or any(c not in '0123456789abcdef' for c in nonce):
            raise Hold('invalid challenge nonce')
        request=certified(self.origin,{'protocol':PROTO,'nonce':nonce,'pin':self.pin,
            'historical_tip':self.body['original_tip']})
        request['inner']=signed_challenge(self.origin,nonce,self.body['original_tip'])
        return request

    def _remote(self,request):
        nonce=request['body']['nonce']
        try:
            with socket.create_connection(self.address,timeout=3) as sock:
                with self.ctx.wrap_socket(sock,server_hostname='localhost') as tls:
                    tls.settimeout(3)
                    presented=hashlib.sha256(tls.getpeercert(binary_form=True)).hexdigest()
                    if presented!=self.deployment['body']['server_fingerprint']:
                        raise Hold('unrecognized TLS server certificate')
                    tls.sendall(canonical(request)+b'\n')
                    data=bytearray()
                    while not data.endswith(b'\n'):
                        part=tls.recv(4096)
                        if not part or len(data)+len(part)>MAX:
                            raise Hold('missing or oversized remote floor response')
                        data.extend(part)
        except (OSError,ssl.SSLError,TimeoutError) as e:
            raise Hold('remote floor unavailable') from e
        try:
            envelope=json.loads(data)
            if envelope.get('ok') is not True:raise Hold('remote floor request refused')
            outer=envelope['response'];b=outer['body'];hist=b['historical_receipt'];h=hist['body']
            cert=b['floor_certificate'];floor=cert['body']
            if (not verify(self.body['operator_public'],b,outer.get('signature','')) or
                b.get('protocol')!=FLOOR_PROTO or b.get('nonce')!=nonce or
                b.get('request_digest')!=digest(request) or b.get('enrollment_pin')!=self.pin or
                b.get('floor_tip')!=self.expected_floor_tip or
                digest(cert)!=self.expected_floor_tip or
                not verify(self.body['operator_public'],floor,cert.get('signature','')) or
                floor.get('protocol')!='SAPPHON-565-reconciliation-certificate-v1' or
                floor.get('inventory_digest')!=self.expected_inventory_digest or
                floor.get('enrollment')!=self.pin or
                not verify(self.body['operator_public'],h,hist.get('signature','')) or
                h.get('protocol')!=PROTO or h.get('nonce')!=nonce or
                h.get('request_digest')!=digest(request) or
                h.get('enrollment_digest')!=self.pin or
                h.get('historical_tip')!=self.body['original_tip'] or
                h.get('original_certificate')!=self.body['original_certificate']):
                raise Hold('remote historical inventory floor mismatch')
            return outer
        except (TypeError,KeyError,ValueError) as e:
            raise Hold('malformed remote floor response') from e

    def consume(self,nonce,expected_local_pin,*,after_remote=None):
        # No network work before durable reservation; no silent retry.
        request=self._request(nonce)
        reserved_pin=self.journal.reserve(nonce,digest(request),expected_local_pin)
        outer=self._remote(request)
        # Testing-only fault injection terminates the actual process, never the service.
        if after_remote is not None:after_remote()
        return self.journal.commit(nonce,outer,reserved_pin)

    def verify_consumed(self,pinned_inventory):
        return self.journal.verify(pinned_inventory)
