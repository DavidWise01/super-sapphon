"""SAPPHON-576 authenticated publication and historical original receipt recovery.

Local mTLS reference; operator administration is NOT independent. No cross-host atomicity.
"""
import hashlib, json, secrets, socket, socketserver, ssl
from contextlib import closing
from publication575 import PublicationCustodian575, OriginReconciliation575, RECEIPT_PROTO
from remote_ack574 import PROTO, MAX, _nonce, AcknowledgmentServer574
from succession492 import Hold, canonical, certified, digest, verify

RECOVER_PROTO='SAPPHON-576-receipt-recovery-v1'

class Custodian576(PublicationCustodian575):
    def recover(self, request):
        b=request.get('body',{}) if isinstance(request,dict) else {}
        if (not isinstance(b,dict) or b.get('protocol')!=RECOVER_PROTO or
            b.get('operation')!='recover' or not _nonce(b.get('nonce')) or
            not _nonce(b.get('challenge')) or b.get('enrollment_pin')!=self.enrollment_pin or
            b.get('floor_tip')!=self.floor_tip or not verify(self.origin_public,b,request.get('signature',''))):
            raise Hold('invalid signed recovery challenge')
        # Recovery nonce remains separate from publication nonces and is never a re-publication.
        import sqlite3
        try:
            with closing(sqlite3.connect(self.path,timeout=5)) as db:
                db.execute('BEGIN IMMEDIATE')
                db.execute('CREATE TABLE IF NOT EXISTS recovery_challenges (challenge TEXT PRIMARY KEY, request_digest TEXT NOT NULL)')
                state=self._audit_publications(db)
                if state['tip']!=b.get('expected_tip') or state['count']!=b.get('expected_count'):
                    raise Hold('remote historical floor mismatch')
                record=db.execute('''SELECT authorization_digest,signed_receipt FROM publication_nonces
                    WHERE nonce=?''',(b['nonce'],)).fetchone()
                if record is None or record[0]!=b.get('authorization_digest'):
                    raise Hold('original remote receipt missing')
                receipt=json.loads(record[1])
                if canonical(receipt)!=record[1]:raise Hold('original bytes unavailable')
                if db.execute('SELECT 1 FROM recovery_challenges WHERE challenge=?',(b['challenge'],)).fetchone():
                    raise Hold('recovery challenge replay')
                signed=certified(self.key,{'protocol':RECOVER_PROTO,'operation':'recover',
                    'challenge':b['challenge'],'request_digest':digest(request),'nonce':b['nonce'],
                    'authorization_digest':record[0],'enrollment_pin':self.enrollment_pin,
                    'floor_tip':self.floor_tip,'count':state['count'],'tip':state['tip'],
                    'original_receipt_hex':record[1].hex()})
                db.execute('INSERT INTO recovery_challenges VALUES (?,?)',(b['challenge'],digest(request)))
                db.commit()
                return signed
        except sqlite3.DatabaseError as e:raise Hold('remote recovery journal unavailable') from e

class _Handler576(socketserver.StreamRequestHandler):
    def handle(self):
        try:
            self.request.settimeout(3)
            raw=self.rfile.readline(MAX+1)
            if len(raw)>MAX or not raw.endswith(b'\n'):raise Hold('invalid frame')
            frame=json.loads(raw)
            if not isinstance(frame,dict):raise Hold('invalid envelope')
            operation=frame.get('operation')
            if operation=='publish':
                result=self.server.authority.publish(frame.get('certificate'),frame.get('authorization'))
            elif operation=='recover':result=self.server.authority.recover(frame.get('request'))
            else:raise Hold('unsupported operation')
            envelope={'ok':True,'response':result}
        except (Hold,ValueError,TypeError,KeyError,OSError,ssl.SSLError) as e:
            envelope={'ok':False,'error':str(e)}
        try:self.wfile.write(canonical(envelope)+b'\n')
        except (OSError,ssl.SSLError):pass

class PublicationServer576(AcknowledgmentServer574):
    def __init__(self,address,authority,cert,key,client_ca):
        super().__init__(address,authority,cert,key,client_ca)
        self.RequestHandlerClass=_Handler576

class PublicationClient576:
    def __init__(self,address,origin_private,operator_public,enrollment_pin,floor_tip,server_fp,ca,cert,key):
        self.address=address;self.origin=origin_private;self.operator_public=operator_public
        self.pin=enrollment_pin;self.floor=floor_tip;self.server_fp=server_fp
        self.ctx=ssl.create_default_context(cafile=str(ca));self.ctx.minimum_version=ssl.TLSVersion.TLSv1_2
        self.ctx.load_cert_chain(str(cert),str(key))
    def _exchange(self,frame):
        try:
            with socket.create_connection(self.address,timeout=3) as sock:
                with self.ctx.wrap_socket(sock,server_hostname='localhost') as tls:
                    tls.settimeout(3)
                    if hashlib.sha256(tls.getpeercert(binary_form=True)).hexdigest()!=self.server_fp:
                        raise Hold('unexpected TLS peer fingerprint')
                    tls.sendall(canonical(frame)+b'\n')
                    data=bytearray()
                    while not data.endswith(b'\n'):
                        part=tls.recv(4096)
                        if not part or len(data)+len(part)>MAX:raise Hold('remote frame truncated')
                        data.extend(part)
        except (OSError,ssl.SSLError,TimeoutError) as e:raise Hold('remote publication witness unavailable') from e
        try:
            env=json.loads(data)
            if env.get('ok') is not True:raise Hold('remote publication HOLD: '+str(env.get('error','unknown')))
            return env['response']
        except (ValueError,TypeError,KeyError) as e:raise Hold('invalid remote envelope') from e
    def publish(self,certificate,authorization):
        body=authorization.get('body',{}) if isinstance(authorization,dict) else {}
        if (body.get('protocol')!=PROTO or body.get('operation')!='publish' or
            not verify(__import__('succession492').public(self.origin),body,authorization.get('signature','')) or
            body.get('certificate_digest')!=digest(certificate)):
            raise Hold('invalid client publication')
        receipt=self._exchange({'operation':'publish','certificate':certificate,'authorization':authorization})
        b=receipt.get('body',{}) if isinstance(receipt,dict) else {}
        if (not verify(self.operator_public,b,receipt.get('signature','')) or
            b.get('protocol')!=RECEIPT_PROTO or b.get('nonce')!=body.get('nonce') or
            b.get('authorization_digest')!=digest(authorization) or
            b.get('certificate_digest')!=digest(certificate) or b.get('ack_tip')!=digest(certificate)):
            raise Hold('remote publication receipt invalid')
        return receipt
    def recover(self,publication_nonce,authorization_digest,expected_tip,expected_count,*,challenge=None):
        req=certified(self.origin,{'protocol':RECOVER_PROTO,'operation':'recover',
            'nonce':publication_nonce,'challenge':challenge or secrets.token_hex(32),
            'authorization_digest':authorization_digest,'expected_tip':expected_tip,
            'expected_count':expected_count,'enrollment_pin':self.pin,'floor_tip':self.floor})
        signed=self._exchange({'operation':'recover','request':req})
        b=signed.get('body',{}) if isinstance(signed,dict) else {}
        if (not verify(self.operator_public,b,signed.get('signature','')) or
            b.get('protocol')!=RECOVER_PROTO or b.get('operation')!='recover' or
            b.get('challenge')!=req['body']['challenge'] or b.get('request_digest')!=digest(req) or
            b.get('nonce')!=publication_nonce or b.get('authorization_digest')!=authorization_digest or
            b.get('enrollment_pin')!=self.pin or b.get('floor_tip')!=self.floor or
            b.get('tip')!=expected_tip or b.get('count')!=expected_count):
            raise Hold('signed recovery response altered')
        try:
            raw=bytes.fromhex(b['original_receipt_hex']);receipt=json.loads(raw)
        except (KeyError,ValueError,TypeError) as e:raise Hold('original receipt bytes unavailable') from e
        rb=receipt.get('body',{}) if isinstance(receipt,dict) else {}
        if (canonical(receipt)!=raw or not verify(self.operator_public,rb,receipt.get('signature','')) or
            rb.get('protocol')!=RECEIPT_PROTO or rb.get('nonce')!=publication_nonce or
            rb.get('authorization_digest')!=authorization_digest or rb.get('ack_tip')!=expected_tip or
            rb.get('sequence')!=expected_count):
            raise Hold('original signed receipt invalid')
        return raw

class LiveOrigin576(OriginReconciliation575):
    """Origin journal uses local verifier for committed exact receipt, remote for retrieval.
    No cross-host atomicity is claimed.
    """
    def __init__(self, custodian, dbpath):
        super().__init__(custodian,dbpath)
    def recover_remote(self,client,nonce,expected_tip,expected_count):
        import sqlite3
        with closing(sqlite3.connect(self.path)) as db:
            row=db.execute('SELECT authorization,cert,status,remote_receipt FROM publication_intents WHERE nonce=?',(nonce,)).fetchone()
        if not row or row[2]!='PENDING' or row[3] is not None:raise Hold('original pending intent absent')
        auth=json.loads(row[0]);cert=json.loads(row[1])
        raw=client.recover(nonce,digest(auth),expected_tip,expected_count)
        receipt=json.loads(raw)
        if receipt['body']['certificate_digest']!=digest(cert):raise Hold('original certificate mismatch')
        # Commit checks exact remote original via SAPPHON-575 authority and retains original canonical bytes.
        self.commit(nonce,receipt)
        return raw
