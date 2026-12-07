"""SAPPHON-564: cross-ledger observation-only consumption reconciliation.

A separate SQLite receipt store is a *reference*, not an independent custodian.
Never repair, retry or rewrite a consumed challenge. Audit always fails closed.
"""
import json, sqlite3
from contextlib import closing
from pathlib import Path
from succession492 import Hold, canonical, digest, verify
from admission563 import ADMISSION_PROTO

PROTO='SAPPHON-564-retained-consumption-v1'

class RetainedReceipts564:
    def __init__(self, path, operator_public, highwater_tip, highwater_ordinal):
        self.path=Path(path); self.path.parent.mkdir(parents=True, exist_ok=True)
        self.pk=operator_public; self.tip=highwater_tip; self.ordinal=highwater_ordinal
        with closing(self._open()) as db:
            db.execute('CREATE TABLE IF NOT EXISTS receipts (nonce TEXT PRIMARY KEY, request_digest TEXT NOT NULL, receipt BLOB NOT NULL, receipt_hash TEXT NOT NULL UNIQUE, highwater_tip TEXT NOT NULL, highwater_ordinal INTEGER NOT NULL)');db.commit()
    def _open(self):
        try:
            db=sqlite3.connect(self.path,timeout=5)
            db.execute('PRAGMA synchronous=FULL')
            return db
        except sqlite3.DatabaseError as exc:raise Hold('retained receipt store unavailable') from exc
    def _validate(self,nonce,request_hash,raw,stored_hash,tip,ordinal):
        try: receipt=json.loads(raw)
        except (TypeError,ValueError) as exc:raise Hold('retained receipt invalid JSON') from exc
        if canonical(receipt)!=raw or digest(receipt)!=stored_hash:raise Hold('retained receipt bytes altered')
        b=receipt.get('body',{}) if isinstance(receipt,dict) else {}
        if (not isinstance(b,dict) or not verify(self.pk,b,receipt.get('signature',''))
            or b.get('protocol')!=ADMISSION_PROTO or b.get('nonce')!=nonce
            or b.get('request_digest')!=request_hash or b.get('highwater_tip')!=tip
            or b.get('highwater_ordinal')!=ordinal or tip!=self.tip or ordinal!=self.ordinal
            or b.get('result_digest')!=digest(b.get('historical_response'))):
            raise Hold('retained receipt signature or ancestry mismatch')
        return receipt
    def audit(self):
        try:
            with closing(self._open()) as db:
                rows=db.execute('SELECT nonce,request_digest,receipt,receipt_hash,highwater_tip,highwater_ordinal FROM receipts ORDER BY nonce').fetchall()
            return {n:self._validate(n,r,raw,h,tip,o) for n,r,raw,h,tip,o in rows}
        except sqlite3.DatabaseError as exc:raise Hold('retained receipt store unreadable') from exc
    def retain(self, receipt):
        b=receipt.get('body',{}) if isinstance(receipt,dict) else {}
        if not isinstance(b,dict):raise Hold('invalid receipt')
        nonce=b.get('nonce');req=b.get('request_digest');tip=b.get('highwater_tip');ord_=b.get('highwater_ordinal')
        raw=canonical(receipt); h=digest(receipt)
        self._validate(nonce,req,raw,h,tip,ord_)
        self.audit()
        try:
            with closing(self._open()) as db:
                db.execute('BEGIN IMMEDIATE')
                db.execute('INSERT INTO receipts VALUES (?,?,?,?,?,?)',(nonce,req,raw,h,tip,ord_));db.commit()
        except sqlite3.IntegrityError as exc:raise Hold('retained receipt already exists') from exc
        except sqlite3.DatabaseError as exc:raise Hold('retained receipt admission failed') from exc
        return h

class Reconciler564:
    """Compare actual committed admission history to authenticated retained receipts.

    PENDING cannot become COMMITTED through reconciliation. Unknown/missing
    records stay HOLD. A separately pinned inventory is required to detect
    *joint* deletion of both local stores.
    """
    def __init__(self, admissions, retained, expected_inventory=None):
        self.admissions=admissions;self.retained=retained
        self.expected_inventory=expected_inventory
    def check(self):
        a=self.admissions.audit(); r=self.retained.audit()
        seen=set()
        for entry in a:
            n=entry['nonce']; seen.add(n)
            if entry['status']!='COMMITTED':raise Hold('unfinished admission requires operator review')
            cert=r.get(n)
            if cert is None:raise Hold('committed admission missing retained receipt')
            if entry['result_digest']!=cert['body']['result_digest']:
                raise Hold('consumed result differs from retained receipt')
        if set(r)!=seen:raise Hold('retained receipt without matching admission')
        inventory=digest(sorted((n,r[n]['body']['request_digest'],digest(r[n])) for n in seen))
        if self.expected_inventory is not None and inventory!=self.expected_inventory:
            raise Hold('pinned historical inventory changed')
        return {'count':len(seen),'inventory_digest':inventory,'nonces':sorted(seen)}