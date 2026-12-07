"""SAPPHON-589: one-use, signed, original-evidence pending acknowledgment reconciliation.

Reference custody remains under one administrator; not independently final.
"""
import hashlib
import json
import sqlite3
from contextlib import closing
from succession492 import Hold, ZERO, canonical, certified, digest, public, verify
from succession588 import PinSuccession588, PROTO as CUSTODY_PROTO
from recovery585 import PROTO as ANCHOR_PROTO
from recovery584 import PROTO as RECOVERY_PROTO
from remote_ack574 import _nonce

PROTO='SAPPHON-589-pending-ack-reconciliation-v1'

class PendingReconciliation589(PinSuccession588):
    def __init__(self, path, custodian_key, anchor_public, enrollment_tip, floor_tip,
                 origin_public, response_public, expected_custody_tip=ZERO):
        self.origin_public=origin_public
        self.response_public=response_public
        super().__init__(path,custodian_key,anchor_public,enrollment_tip,floor_tip,expected_custody_tip)
        with closing(sqlite3.connect(self.path,timeout=5)) as db:
            db.execute('''CREATE TABLE IF NOT EXISTS reconciliation589 (
                nonce TEXT PRIMARY KEY, request_hash TEXT NOT NULL UNIQUE,
                recovery_nonce TEXT NOT NULL UNIQUE, anchor_digest TEXT NOT NULL UNIQUE,
                custody_tip TEXT NOT NULL UNIQUE, receipt BLOB NOT NULL)''')
            db.commit()
        self.audit_reconciliation()

    def _audit_reconciliation_db(self, db):
        state=self._audit_db(db)
        records=db.execute('SELECT nonce,request_hash,recovery_nonce,anchor_digest,custody_tip,receipt FROM reconciliation589 ORDER BY rowid').fetchall()
        custody_rows={r[0]:r for r in db.execute('SELECT ordinal,previous,custody_tip,recovery_tip,anchor,certificate FROM pin_succession588')}
        seen=set()
        for nonce,request_hash,rnonce,ad,tip,raw in records:
            try:
                cert=json.loads(raw);body=cert['body']
                row=next((r for r in custody_rows.values() if r[2]==tip),None)
                if (not _nonce(nonce) or nonce in seen or not _nonce(rnonce) or row is None
                    or row[3]!=ad or digest(json.loads(row[4]))!=ad
                    or body.get('protocol')!=PROTO or body.get('nonce')!=nonce
                    or body.get('request_hash')!=request_hash or body.get('recovery_nonce')!=rnonce
                    or body.get('anchor_digest')!=ad or body.get('custody_tip')!=tip
                    or body.get('custody_certificate_hash')!=hashlib.sha256(row[5]).hexdigest()
                    or canonical(cert)!=raw or not verify(self.pk,body,cert['signature'])):
                    raise Hold('altered one-use reconciliation evidence')
                seen.add(nonce)
            except (KeyError,ValueError,TypeError) as exc:raise Hold('malformed reconciliation evidence') from exc
        return {**state,'reconciliation_count':len(records)}

    def audit_reconciliation(self):
        with self.lock, closing(sqlite3.connect(self.path,timeout=5)) as db:
            return self._audit_reconciliation_db(db)

    def reconcile(self, source_path, challenge):
        """Only original committed, exact-byte verified source evidence may be acknowledged.

        Custody certificate + consumed challenge + reconciliation response share ONE
        custody transaction. Source snapshot is read-only and not distributed-atomic.
        """
        body=challenge.get('body',{}) if isinstance(challenge,dict) else {}
        if (not isinstance(body,dict) or body.get('protocol')!=PROTO
            or body.get('operation')!='reconcile' or not _nonce(body.get('nonce'))
            or not _nonce(body.get('recovery_nonce')) or body['nonce']==body['recovery_nonce']
            or body.get('expected_custody_tip')!=self.expected_tip
            or body.get('enrollment_tip')!=self.enrollment_tip or body.get('floor_tip')!=self.floor_tip
            or not verify(self.origin_public,body,challenge.get('signature',''))):
            raise Hold('untrusted original-origin reconciliation challenge')
        with self.lock:
            try:
                with closing(sqlite3.connect(self.path,timeout=5)) as custody, closing(sqlite3.connect(str(source_path),timeout=5)) as source:
                    custody.execute('BEGIN IMMEDIATE')
                    source.execute('BEGIN')
                    state=self._audit_reconciliation_db(custody)
                    if custody.execute('SELECT 1 FROM reconciliation589 WHERE nonce=?',(body['nonce'],)).fetchone():
                        raise Hold('replayed reconciliation challenge')
                    # No gaps, unacknowledged ancestors, or unrecognized extra entries.
                    current=source.execute('SELECT ordinal,nonce,request_hash,response_hash,previous,tip,certificate FROM recovery_anchors585 ORDER BY ordinal').fetchall()
                    recovery=source.execute('SELECT nonce,request_hash,original_nonce,response FROM recovery584 ORDER BY rowid').fetchall()
                    enrolled=custody.execute('SELECT ordinal,anchor FROM pin_succession588 ORDER BY ordinal').fetchall()
                    if len(current)!=len(recovery) or len(current)!=state['count']+1:
                        raise Hold('not exactly one pending original recovery')
                    for (n,raw),(ordinal,nonce,rh,sh,previous,tip,rawcert) in zip(enrolled,current):
                        if n!=ordinal or raw!=rawcert:raise Hold('historical original custody mismatch')
                    ordinal,nonce,rh,sh,previous,tip,raw_anchor=current[-1]
                    rnonce,rrh,original_nonce,raw_response=recovery[-1]
                    anchor=json.loads(raw_anchor); ab=anchor['body'];signed=json.loads(raw_response);rb=signed['body']
                    if (ordinal!=state['count']+1 or nonce!=body['recovery_nonce']
                        or body.get('anchor_digest')!=digest(anchor) or tip!=digest(anchor)
                        or previous!=state['recovery_tip'] or ab.get('previous')!=previous
                        or ab.get('ordinal')!=ordinal or ab.get('nonce')!=nonce
                        or ab.get('protocol')!=ANCHOR_PROTO or ab.get('request_hash')!=rh
                        or ab.get('response_hash')!=sh or ab.get('enrollment_tip')!=self.enrollment_tip
                        or ab.get('floor_tip')!=self.floor_tip or canonical(anchor)!=raw_anchor
                        or not verify(self.anchor_public,ab,anchor['signature'])
                        or rnonce!=nonce or rrh!=rh or hashlib.sha256(raw_response).hexdigest()!=sh
                        or canonical(signed)!=raw_response or rb.get('protocol')!=RECOVERY_PROTO
                        or rb.get('nonce')!=nonce or rb.get('request_hash')!=rh
                        or rb.get('original_nonce')!=original_nonce
                        or not verify(self.response_public,rb,signed['signature'])):
                        raise Hold('original pending recovery evidence invalid')
                    if body.get('response_sha256')!=hashlib.sha256(raw_response).hexdigest():
                        raise Hold('wrong original recovery receipt fingerprint')
                    # Insert the original anchor bytes; no source reconstruction or signing a replacement.
                    custody_body={'protocol':CUSTODY_PROTO,'ordinal':ordinal,
                        'previous':state['custody_tip'],'previous_recovery_tip':state['recovery_tip'],
                        'recovery_tip':tip,'anchor_digest':tip,'enrollment_tip':self.enrollment_tip,
                        'floor_tip':self.floor_tip,'anchor_public':self.anchor_public}
                    custody_cert=certified(self.key,custody_body);custody_tip=digest(custody_cert)
                    raw_custody_cert=canonical(custody_cert)
                    custody.execute('INSERT INTO pin_succession588 VALUES(?,?,?,?,?,?)',(
                        ordinal,state['custody_tip'],custody_tip,tip,raw_anchor,raw_custody_cert))
                    receipt_body={'protocol':PROTO,'nonce':body['nonce'],'request_hash':digest(challenge),
                        'recovery_nonce':nonce,'anchor_digest':tip,'custody_tip':custody_tip,
                        'custody_certificate_hash':hashlib.sha256(raw_custody_cert).hexdigest()}
                    receipt=certified(self.key,receipt_body)
                    custody.execute('INSERT INTO reconciliation589 VALUES(?,?,?,?,?,?)',(
                        body['nonce'],digest(challenge),nonce,tip,custody_tip,canonical(receipt)))
                    self._interrupt589('before_custody_commit')
                    # Preserve the signed external pin at the caller boundary; cannot prove
                    # rollback-resistance if that externally held value is lost.
                    self.expected_tip=custody_tip
                    try:self._audit_reconciliation_db(custody)
                    except BaseException:
                        self.expected_tip=state['custody_tip'];raise
                    custody.commit();source.rollback()
                    return receipt
            except (sqlite3.DatabaseError,KeyError,ValueError,TypeError) as exc:
                raise Hold('original pending reconciliation unavailable') from exc

    def _interrupt589(self,point):return None
