"""SAPPHON-588: separately stored signed recovery-pin succession.

Every acknowledgement authenticates the original recovery-anchor certificate.
A separate retained custody-tip argument is the rollback boundary. A single
operator controls both fixture databases: independent custody remains HOLD.
"""
import json, sqlite3, threading
from contextlib import closing
from succession492 import Hold, ZERO, canonical, certified, digest, public, verify
from recovery585 import PROTO as ANCHOR_PROTO

PROTO = 'SAPPHON-588-signed-pin-succession-v1'

class PinSuccession588:
    def __init__(self, path, custodian_key, anchor_public, enrollment_tip, floor_tip,
                 expected_custody_tip=ZERO):
        self.path=str(path);self.key=custodian_key;self.pk=public(custodian_key)
        self.anchor_public=anchor_public;self.enrollment_tip=enrollment_tip
        self.floor_tip=floor_tip;self.expected_tip=expected_custody_tip
        self.lock=threading.RLock()
        with closing(sqlite3.connect(self.path,timeout=5)) as db:
            db.execute('PRAGMA synchronous=FULL')
            db.execute('''CREATE TABLE IF NOT EXISTS pin_succession588 (
                ordinal INTEGER PRIMARY KEY, previous TEXT NOT NULL,
                custody_tip TEXT NOT NULL UNIQUE, recovery_tip TEXT NOT NULL UNIQUE,
                anchor BLOB NOT NULL, certificate BLOB NOT NULL)''')
            db.commit()
        self.audit()

    def _audit_db(self, db):
        rows=db.execute('SELECT ordinal,previous,custody_tip,recovery_tip,anchor,certificate FROM pin_succession588 ORDER BY ordinal').fetchall()
        prior_custody=ZERO;prior_recovery=ZERO
        for n,(ordinal,previous,tip,recovery_tip,raw_anchor,raw_cert) in enumerate(rows,1):
            try:
                anchor=json.loads(raw_anchor);certificate=json.loads(raw_cert)
                ab=anchor['body'];cb=certificate['body']
                required={'protocol':PROTO,'ordinal':n,'previous':prior_custody,
                    'previous_recovery_tip':prior_recovery,'recovery_tip':recovery_tip,
                    'anchor_digest':digest(anchor),'enrollment_tip':self.enrollment_tip,
                    'floor_tip':self.floor_tip,'anchor_public':self.anchor_public}
                if (ordinal!=n or previous!=prior_custody or tip!=digest(certificate)
                    or cb!=required or canonical(anchor)!=raw_anchor or canonical(certificate)!=raw_cert
                    or not verify(self.pk,cb,certificate['signature'])
                    or ab.get('protocol')!=ANCHOR_PROTO or ab.get('ordinal')!=n
                    or ab.get('previous')!=prior_recovery or ab.get('enrollment_tip')!=self.enrollment_tip
                    or ab.get('floor_tip')!=self.floor_tip or digest(anchor)!=recovery_tip
                    or not verify(self.anchor_public,ab,anchor['signature'])):
                    raise Hold('historical custody signature or ancestry invalid')
            except (ValueError,TypeError,KeyError,IndexError) as e:
                raise Hold('malformed historical pin succession') from e
            prior_custody=tip;prior_recovery=recovery_tip
        if prior_custody!=self.expected_tip:raise Hold('externally expected custody tip differs')
        return {'count':len(rows),'custody_tip':prior_custody,'recovery_tip':prior_recovery}

    def audit(self):
        with self.lock:
            try:
                with closing(sqlite3.connect(self.path,timeout=5)) as db:
                    return self._audit_db(db)
            except sqlite3.DatabaseError as e:raise Hold('custody database unavailable') from e

    def acknowledge(self, anchor, expected_custody_tip):
        with self.lock:
            if expected_custody_tip!=self.expected_tip:raise Hold('stale custodian highwater')
            try:
                with closing(sqlite3.connect(self.path,timeout=5)) as db:
                    db.execute('BEGIN IMMEDIATE')
                    state=self._audit_db(db)
                    ab=anchor.get('body',{})
                    if (not isinstance(ab,dict) or ab.get('protocol')!=ANCHOR_PROTO
                        or ab.get('ordinal')!=state['count']+1
                        or ab.get('previous')!=state['recovery_tip']
                        or ab.get('enrollment_tip')!=self.enrollment_tip
                        or ab.get('floor_tip')!=self.floor_tip
                        or not verify(self.anchor_public,ab,anchor.get('signature',''))):
                        raise Hold('untrusted original recovery anchor')
                    new_recovery_tip=digest(anchor)
                    body={'protocol':PROTO,'ordinal':state['count']+1,'previous':state['custody_tip'],
                        'previous_recovery_tip':state['recovery_tip'],'recovery_tip':new_recovery_tip,
                        'anchor_digest':new_recovery_tip,'enrollment_tip':self.enrollment_tip,
                        'floor_tip':self.floor_tip,'anchor_public':self.anchor_public}
                    certificate=certified(self.key,body);new_tip=digest(certificate)
                    db.execute('INSERT INTO pin_succession588 VALUES(?,?,?,?,?,?)',(
                        body['ordinal'],body['previous'],new_tip,new_recovery_tip,
                        canonical(anchor),canonical(certificate)))
                    db.commit()
                    self.expected_tip=new_tip
                    return certificate
            except (sqlite3.DatabaseError,ValueError,TypeError,KeyError) as e:
                raise Hold('custodian pin acknowledgment failed') from e

    def check_source(self, source_path):
        """Fail closed on pending (committed yet unacknowledged) recovery receipts."""
        with self.lock:
            try:
                with closing(sqlite3.connect(self.path)) as escrow,closing(sqlite3.connect(source_path)) as source:
                    state=self._audit_db(escrow)
                    anchors=source.execute('SELECT ordinal,certificate FROM recovery_anchors585 ORDER BY ordinal').fetchall()
                    if len(anchors)!=state['count']:raise Hold('recovery highwater pending or substituted')
                    retained=escrow.execute('SELECT ordinal,anchor FROM pin_succession588 ORDER BY ordinal').fetchall()
                    for (a,b),(n,raw) in zip(anchors,retained):
                        if a!=n or b!=raw:raise Hold('original recovery anchor differs from retained copy')
                    return state
            except sqlite3.DatabaseError as e:raise Hold('source checkpoint unavailable') from e
