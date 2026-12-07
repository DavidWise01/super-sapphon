"""SAPPHON-565: signed, append-only reconciliation inventories.

Separate path is not proof of independent authority. Historical pin must be
provided to readback; never derive the expected pin from the store being checked.
"""
import json, sqlite3
from contextlib import closing
from pathlib import Path
from succession492 import Hold, ZERO, canonical, digest, verify, certified
from reconcile564 import Reconciler564

PROTO = 'SAPPHON-565-reconciliation-certificate-v1'

class InventoryFloor565:
    def __init__(self, path, operator_public, enrollment_digest):
        self.path=Path(path);self.path.parent.mkdir(parents=True,exist_ok=True)
        self.public=operator_public;self.enrollment=enrollment_digest
        with closing(self._open()) as db:
            db.execute('CREATE TABLE IF NOT EXISTS floors (seq INTEGER PRIMARY KEY, previous TEXT NOT NULL, cert BLOB NOT NULL, tip TEXT NOT NULL UNIQUE)')
            db.commit()
    def _open(self):
        try:
            c=sqlite3.connect(self.path,timeout=5)
            c.execute('PRAGMA synchronous=FULL')
            return c
        except sqlite3.DatabaseError as exc:raise Hold('floor database unavailable') from exc
    def audit(self, expected_tip):
        if expected_tip is None:raise Hold('external expected tip required')
        try:
            with closing(self._open()) as db:
                rows=db.execute('SELECT seq,previous,cert,tip FROM floors ORDER BY seq').fetchall()
        except sqlite3.DatabaseError as exc:raise Hold('floor database readback unavailable') from exc
        previous=ZERO
        for i,(seq,prev,raw,tip) in enumerate(rows,1):
            try: cert=json.loads(raw)
            except (TypeError,ValueError) as exc:raise Hold('floor JSON damaged') from exc
            body=cert.get('body',{}) if isinstance(cert,dict) else {}
            if (seq!=i or prev!=previous or not isinstance(body,dict) or canonical(cert)!=raw
                or not verify(self.public,body,cert.get('signature',''))
                or body.get('protocol')!=PROTO or body.get('enrollment')!=self.enrollment
                or body.get('sequence')!=seq or body.get('previous')!=prev
                or not isinstance(body.get('inventory_digest'),str)
                or not isinstance(body.get('count'),int) or body.get('count')<0
                or digest(cert)!=tip):raise Hold('floor chain altered')
            previous=tip
        if previous!=expected_tip:raise Hold('surviving historical floor mismatch')
        return {'count':len(rows),'tip':previous,'last_certificate':cert if rows else None}
    def append(self, signer, reconciler, expected_tip):
        # Preflight against a caller-held floor pin, then recheck inside the transaction.
        current=self.audit(expected_tip)
        verified=reconciler.check()
        body={'protocol':PROTO,'enrollment':self.enrollment,'sequence':current['count']+1,
              'previous':expected_tip,'inventory_digest':verified['inventory_digest'],
              'count':verified['count']}
        cert=certified(signer,body)
        if not verify(self.public,body,cert['signature']):raise Hold('wrong floor signer')
        tip=digest(cert)
        try:
            with closing(self._open()) as db:
                db.execute('BEGIN IMMEDIATE')
                rows=db.execute('SELECT seq,previous,cert,tip FROM floors ORDER BY seq').fetchall()
                # Compare exact tip and length with preflight before write.
                if len(rows)!=current['count'] or (rows[-1][3] if rows else ZERO)!=expected_tip:
                    raise Hold('concurrent historical floor advancement')
                # Source may have changed between preflight and write: fail closed.
                if reconciler.check()!=verified:raise Hold('source inventory changed during issue')
                db.execute('INSERT INTO floors VALUES (?,?,?,?)', (body['sequence'],expected_tip,canonical(cert),tip))
                db.commit()
        except sqlite3.DatabaseError as exc:raise Hold('floor write failed') from exc
        return {'certificate':cert,'tip':tip}
    def verify_exact(self, expected_tip, reconciler):
        state=self.audit(expected_tip)
        cert=state['last_certificate']
        if cert is None:raise Hold('no historical certificate enrolled')
        current=reconciler.check()
        if current['inventory_digest']!=cert['body']['inventory_digest'] or current['count']!=cert['body']['count']:
            raise Hold('local ledgers diverge from independently pinned certificate')
        return cert
