"""SAPPHON-575: remote publication nonce retention and observation-only reconciliation.

The reference uses a locally administered SQLite custodian, not independent
historical custody or a distributed atomic transaction.
"""
import json
import sqlite3
from contextlib import closing
from pathlib import Path
from remote_ack574 import RemoteAcknowledgment574, PROTO, ACK_PROTOCOL, _nonce
from inventory571 import ZERO
from succession492 import Hold, canonical, certified, digest, verify

RECEIPT_PROTO = 'SAPPHON-575-publication-receipt-v1'

class PublicationCustodian575(RemoteAcknowledgment574):
    def __init__(self, path, operator_private, enrollment_pin, floor_tip, origin_public):
        super().__init__(path, operator_private, enrollment_pin, floor_tip, origin_public)
        with closing(sqlite3.connect(self.path)) as db:
            db.execute('''CREATE TABLE IF NOT EXISTS publication_nonces (
                nonce TEXT PRIMARY KEY, authorization_digest TEXT NOT NULL,
                certificate_digest TEXT NOT NULL, ack_tip TEXT NOT NULL UNIQUE,
                signed_receipt BLOB NOT NULL)''')
            db.commit()
        self.audit_publications()

    def _audit_publications(self, db):
        state=self._audit(db)
        rows=db.execute('''SELECT nonce,authorization_digest,certificate_digest,ack_tip,signed_receipt
            FROM publication_nonces ORDER BY rowid''').fetchall()
        # One publication receipt for every signed certificate. No partial or orphan admission.
        if len(rows)!=state['count']:
            raise Hold('publication nonce inventory differs from retained history')
        used=set()
        for index,(nonce,auth_digest,cert_digest,tip,raw) in enumerate(rows):
            cert=state['certificates'][index]
            if not _nonce(nonce) or nonce in used or not _hex64(auth_digest):
                raise Hold('publication nonce inventory malformed')
            used.add(nonce)
            try: receipt=json.loads(raw)
            except (TypeError,ValueError) as e: raise Hold('publication receipt unreadable') from e
            b=receipt.get('body',{}) if isinstance(receipt,dict) else {}
            if (canonical(receipt)!=raw or not verify(self.operator_public,b,receipt.get('signature',''))
                or b.get('protocol')!=RECEIPT_PROTO or b.get('nonce')!=nonce
                or b.get('authorization_digest')!=auth_digest or b.get('certificate_digest')!=cert_digest
                or b.get('ack_tip')!=tip or b.get('sequence')!=index+1
                or digest(cert)!=cert_digest or digest(cert)!=tip
                or not _hex64(b.get('previous_tip')) or b['previous_tip']!=(digest(state['certificates'][index-1]) if index else ZERO)):
                raise Hold('remote publication receipt ancestry invalid')
        return {'count':state['count'],'tip':state['tip'], 'receipts':[
            json.loads(row[4]) for row in rows], 'certificates':state['certificates']}

    def audit_publications(self, *, pinned_tip=None, pinned_count=None):
        try:
            with closing(sqlite3.connect(self.path)) as db:
                s=self._audit_publications(db)
        except sqlite3.DatabaseError as e:raise Hold('publication journal unavailable') from e
        if pinned_tip is not None and s['tip']!=pinned_tip:raise Hold('retained publication tip mismatch')
        if pinned_count is not None and s['count']!=pinned_count:raise Hold('retained publication ordinal mismatch')
        return s

    def publish(self, cert, origin_authorization, *, before_commit=None):
        if not isinstance(cert,dict) or not isinstance(origin_authorization,dict):raise Hold('invalid publication payload')
        b=origin_authorization.get('body',{})
        if (not isinstance(b,dict) or b.get('protocol')!=PROTO or b.get('operation')!='publish'
            or not _nonce(b.get('nonce')) or b.get('certificate_digest')!=digest(cert)
            or not verify(self.origin_public,b,origin_authorization.get('signature',''))):
            raise Hold('invalid signed publication authorization')
        try:
            with closing(sqlite3.connect(self.path, timeout=5)) as db:
                db.execute('BEGIN IMMEDIATE')
                state=self._audit_publications(db)
                h=cert.get('body',{})
                if (h.get('predecessor')!=state['tip'] or h.get('sequence')!=state['count']+1
                    or h.get('ordinal')!=state['count']+1 or h.get('protocol')!=ACK_PROTOCOL
                    or h.get('operator_public')!=self.operator_public
                    or h.get('enrollment_pin')!=self.enrollment_pin or h.get('floor_tip')!=self.floor_tip
                    or h.get('previous_inventory_tip')!=(state['certificates'][-1]['body']['inventory_tip'] if state['count'] else ZERO)
                    or not verify(self.operator_public,h,cert.get('signature',''))):
                    raise Hold('remote publication predecessor invalid')
                if db.execute('SELECT 1 FROM publication_nonces WHERE nonce=?',(b['nonce'],)).fetchone():
                    raise Hold('publication nonce replay')
                new_tip=digest(cert)
                receipt=certified(self.key,{'protocol':RECEIPT_PROTO,'nonce':b['nonce'],
                    'authorization_digest':digest(origin_authorization),'certificate_digest':new_tip,
                    'sequence':state['count']+1,'previous_tip':state['tip'],'ack_tip':new_tip})
                db.execute('INSERT INTO ack VALUES (?,?,?,?)', (h['sequence'],state['tip'],canonical(cert),new_tip))
                db.execute('INSERT INTO publication_nonces VALUES (?,?,?,?,?)',
                    (b['nonce'],digest(origin_authorization),new_tip,new_tip,canonical(receipt)))
                if before_commit is not None:before_commit()
                db.commit()
                return receipt
        except sqlite3.DatabaseError as e:raise Hold('publication transaction failed') from e

    def historical_receipt(self,nonce,*,authorization_digest,expected_tip,expected_count):
        if not _nonce(nonce) or not _hex64(authorization_digest):raise Hold('invalid receipt lookup')
        state=self.audit_publications(pinned_tip=expected_tip,pinned_count=expected_count)
        for rec in state['receipts']:
            b=rec['body']
            if b['nonce']==nonce:
                if b['authorization_digest']!=authorization_digest:
                    raise Hold('historical authorization mismatch')
                return rec
        raise Hold('missing original remote publication receipt')

def _hex64(x):
    return isinstance(x,str) and len(x)==64 and all(c in '0123456789abcdef' for c in x)

class OriginReconciliation575:
    """Observation only. Never reconstructs a missing original certificate."""
    def __init__(self, custodian, origin_db_path):
        self.remote=custodian;self.path=str(Path(origin_db_path))
        with closing(sqlite3.connect(self.path)) as db:
            db.execute('''CREATE TABLE IF NOT EXISTS publication_intents (
                nonce TEXT PRIMARY KEY, authorization BLOB NOT NULL, cert BLOB NOT NULL,
                status TEXT NOT NULL CHECK(status IN ('PENDING','COMMITTED')),
                remote_receipt BLOB)''')
            db.commit()

    def reserve(self, cert, authorization):
        b=authorization.get('body',{}) if isinstance(authorization,dict) else {}
        if (not _nonce(b.get('nonce')) or b.get('certificate_digest')!=digest(cert)
            or not verify(self.remote.origin_public,b,authorization.get('signature',''))):
            raise Hold('invalid origin publication intent')
        with closing(sqlite3.connect(self.path)) as db:
            try:
                db.execute('INSERT INTO publication_intents VALUES (?,?,?,?,NULL)',
                    (b['nonce'],canonical(authorization),canonical(cert),'PENDING'))
                db.commit()
            except sqlite3.IntegrityError as e:raise Hold('origin publication nonce reuse') from e
        return b['nonce']

    def commit(self,nonce,receipt):
        with closing(sqlite3.connect(self.path)) as db:
            row=db.execute('SELECT authorization,cert,status FROM publication_intents WHERE nonce=?',(nonce,)).fetchone()
            if not row or row[2]!='PENDING':raise Hold('no pending original publication')
            authorization=json.loads(row[0]);cert=json.loads(row[1]);b=receipt.get('body',{})
            if (not verify(self.remote.operator_public,b,receipt.get('signature','')) or
                b.get('protocol')!=RECEIPT_PROTO or b.get('nonce')!=nonce or
                b.get('authorization_digest')!=digest(authorization) or
                b.get('certificate_digest')!=digest(cert)):
                raise Hold('remote original receipt differs')
            # Independent remote readback before commit. Not an atomic cross-DB commit.
            state=self.remote.audit_publications()
            original=self.remote.historical_receipt(nonce,
                authorization_digest=digest(authorization),expected_tip=state['tip'],expected_count=state['count'])
            if canonical(original)!=canonical(receipt):raise Hold('substituted historical receipt')
            db.execute('UPDATE publication_intents SET status=?,remote_receipt=? WHERE nonce=?',
                ('COMMITTED',canonical(receipt),nonce));db.commit()
            return receipt

    def reconcile(self,nonce,*,pinned_remote_tip,pinned_remote_count):
        with closing(sqlite3.connect(self.path)) as db:
            row=db.execute('SELECT authorization,cert,status,remote_receipt FROM publication_intents WHERE nonce=?',(nonce,)).fetchone()
        if not row:raise Hold('missing original local publication intent')
        auth=json.loads(row[0]); cert=json.loads(row[1]); status=row[2]
        original=self.remote.historical_receipt(nonce,authorization_digest=digest(auth),
            expected_tip=pinned_remote_tip,expected_count=pinned_remote_count)
        if original['body']['certificate_digest']!=digest(cert):raise Hold('historical publication certificate differs')
        if status=='COMMITTED':
            if row[3] is None or row[3]!=canonical(original):raise Hold('committed origin receipt differs')
            return 'VERIFIED'
        if status=='PENDING' and row[3] is None:
            return 'RECOVERABLE_ORIGINAL'
        raise Hold('origin publication intent corrupted')
