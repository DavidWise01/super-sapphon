"""SAPPHON-582: signed, separately retained read-nonce highwater.

A local, two-SQLite reference. This is fail-closed reconciliation, not atomic
cross-database durability and not evidence of independently administered custody.
"""
import hashlib
import sqlite3
import threading
from contextlib import closing
from succession492 import Hold, canonical, certified, digest, public, verify, ZERO
from provision581 import Provisioning581, PROTO as READ_PROTO

PROTO = 'SAPPHON-582-read-nonce-highwater-v1'


class ReadNonceHighwater582(Provisioning581):
    def __init__(self, db_path, anchor_path, key, anchor_key, origin_public,
                 enrollment_public, enrollment_tip, floor_tip, pinned_tip=ZERO):
        super().__init__(db_path, key, origin_public, enrollment_public, enrollment_tip, floor_tip)
        self.anchor_path = str(anchor_path)
        self.anchor_key = anchor_key
        self.anchor_pk = public(anchor_key)
        self.pinned_tip = pinned_tip
        self.lock = threading.RLock()
        with closing(sqlite3.connect(self.anchor_path)) as db:
            db.execute('CREATE TABLE IF NOT EXISTS anchors (ordinal INTEGER PRIMARY KEY, nonce TEXT NOT NULL UNIQUE, request_hash TEXT NOT NULL, response_hash TEXT NOT NULL, previous TEXT NOT NULL, tip TEXT NOT NULL, certificate BLOB NOT NULL)')
            db.execute('CREATE TABLE IF NOT EXISTS audits (nonce TEXT PRIMARY KEY, response BLOB NOT NULL)')
            db.commit()
        self.audit()

    def _records(self, db):
        try:
            return db.execute('SELECT nonce,req_hash,response FROM reads ORDER BY rowid').fetchall()
        except sqlite3.DatabaseError as exc:
            raise Hold('original read journal unavailable') from exc

    def audit(self):
        try:
            with closing(sqlite3.connect(self.path)) as original, closing(sqlite3.connect(self.anchor_path)) as retained:
                reads = self._records(original)
                rows = retained.execute('SELECT ordinal,nonce,request_hash,response_hash,previous,tip,certificate FROM anchors ORDER BY ordinal').fetchall()
            if len(rows) != len(reads):
                raise Hold('retained nonce inventory disagrees with original')
            tip = ZERO
            for index, (row, original) in enumerate(zip(rows, reads), 1):
                ordinal, nonce, request_hash, response_hash, previous, claimed_tip, raw = row
                if ordinal != index or previous != tip or (nonce,request_hash,response_hash)!=(original[0],original[1],hashlib.sha256(original[2]).hexdigest()):
                    raise Hold('read-nonce history changed')
                import json
                certificate=json.loads(raw)
                body=certificate['body']
                expected={'protocol':PROTO,'ordinal':index,'nonce':nonce,'request_hash':request_hash,
                          'response_hash':response_hash,'previous':tip,'enrollment_tip':self.etip,'floor_tip':self.ftip}
                if body!=expected or not verify(self.anchor_pk,body,certificate['signature']) or canonical(certificate)!=raw:
                    raise Hold('invalid signed nonce history')
                tip=digest(certificate)
                if claimed_tip!=tip:raise Hold('nonce highwater digest changed')
            if tip != self.pinned_tip:raise Hold('retained nonce highwater differs from verifier pin')
            return {'count':len(rows),'tip':tip}
        except (sqlite3.DatabaseError, KeyError, ValueError, TypeError) as exc:
            raise Hold('retained nonce ledger unavailable or corrupt') from exc

    def respond(self, request):
        b=request.get('body',{}) if isinstance(request,dict) else {}
        if isinstance(b,dict) and b.get('protocol')==PROTO:
            return self._respond_audit(request)
        with self.lock:
            state=self.audit()
            receipt=super().respond(request)
            # An interruption here leaves a read in the origin journal but no
            # retained checkpoint. Next admission fails CLOSED; do not repair.
            nonce=request['body']['nonce']
            with closing(sqlite3.connect(self.path)) as original:
                row=original.execute('SELECT req_hash,response FROM reads WHERE nonce=?',(nonce,)).fetchone()
            if not row or canonical(receipt)!=row[1]:raise Hold('missing original response bytes')
            body={'protocol':PROTO,'ordinal':state['count']+1,'nonce':nonce,
                  'request_hash':row[0],'response_hash':hashlib.sha256(row[1]).hexdigest(),
                  'previous':state['tip'],'enrollment_tip':self.etip,'floor_tip':self.ftip}
            cert=certified(self.anchor_key,body);tip=digest(cert)
            try:
                with closing(sqlite3.connect(self.anchor_path,timeout=5)) as db:
                    db.execute('BEGIN IMMEDIATE')
                    db.execute('INSERT INTO anchors VALUES(?,?,?,?,?,?,?)',
                               (body['ordinal'],nonce,row[0],body['response_hash'],state['tip'],tip,canonical(cert)))
                    db.commit()
            except sqlite3.DatabaseError as exc:raise Hold('nonce retention failed; manual HOLD required') from exc
            self.pinned_tip=tip
            self.audit()
            return receipt

    def _respond_audit(self, request):
        b=request.get('body',{})
        if (b.get('operation')!='audit' or b.get('enrollment_tip')!=self.etip
            or b.get('floor_tip')!=self.ftip or not isinstance(b.get('nonce'),str)
            or len(b['nonce'])!=64 or any(ch not in '0123456789abcdef' for ch in b['nonce'])
            or not verify(self.origin_pk,b,request.get('signature',''))):
            raise Hold('unauthorized historical readback')
        with self.lock:
            state=self.audit()
            with closing(sqlite3.connect(self.anchor_path,timeout=5)) as db:
                db.execute('BEGIN IMMEDIATE')
                if db.execute('SELECT 1 FROM audits WHERE nonce=?',(b['nonce'],)).fetchone():raise Hold('audit nonce replay')
                certificate=certified(self.anchor_key,{'protocol':PROTO,'operation':'audit',
                    'nonce':b['nonce'],'request_hash':digest(request),'count':state['count'],
                    'tip':state['tip'],'enrollment_tip':self.etip,'floor_tip':self.ftip})
                db.execute('INSERT INTO audits VALUES(?,?)',(b['nonce'],canonical(certificate)))
                db.commit()
            return certificate

class PinnedClient582:
    """Authenticated independent query of the retained nonce checkpoint."""
    def __init__(self, provision_client, anchor_public):
        self.client=provision_client
        self.anchor_public=anchor_public

    def read_highwater(self, expected_tip, expected_count, nonce):
        import json, socket, ssl
        from succession492 import certified
        c=self.client
        request=certified(c.origin,{'protocol':PROTO,'operation':'audit','nonce':nonce,
                                     'enrollment_tip':c.etip,'floor_tip':c.ftip})
        try:
            with socket.create_connection(c.address,timeout=3) as sock:
                with c.ctx.wrap_socket(sock,server_hostname='localhost') as tls:
                    tls.settimeout(3)
                    if hashlib.sha256(tls.getpeercert(binary_form=True)).hexdigest()!=c.fp:
                        raise Hold('historical peer identity changed')
                    tls.sendall(canonical(request)+b'\n')
                    buf=bytearray()
                    while not buf.endswith(b'\n'):
                        fragment=tls.recv(8192)
                        if not fragment or len(buf)+len(fragment)>262144:
                            raise Hold('historical readback incomplete')
                        buf.extend(fragment)
        except (OSError,ssl.SSLError,TimeoutError) as exc:
            raise Hold('historical readback transport failed') from exc
        try:
            envelope=json.loads(buf)
            if envelope.get('ok') is not True:raise Hold('historical readback refused')
            certificate=envelope['response'];body=certificate['body']
            if (not verify(self.anchor_public,body,certificate['signature'])
                or body.get('protocol')!=PROTO or body.get('operation')!='audit'
                or body.get('nonce')!=nonce or body.get('request_hash')!=digest(request)
                or body.get('tip')!=expected_tip or body.get('count')!=expected_count
                or body.get('enrollment_tip')!=c.etip or body.get('floor_tip')!=c.ftip):
                raise Hold('historical highwater disagrees with original pin')
            return certificate
        except (KeyError,ValueError,TypeError) as exc:
            raise Hold('malformed historical response') from exc
