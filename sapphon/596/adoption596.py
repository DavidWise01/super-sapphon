"""SAPPHON-596: separately retained adoption of a recovered original commitment.

Adoption is a distinct SQLite transaction, not a distributed atomic commit.
Independent administration / independently preserved expected tip are required
before this can establish finality. Default authority status: HOLD.
"""
import hashlib
import json
import sqlite3
import threading
from contextlib import closing

from succession492 import Hold, ZERO, canonical, certified, digest, public, verify
from witness592 import _hex64
from readback595 import verify_probe

PROTO='SAPPHON-596-recovered-highwater-adoption-v1'


class RecoveryAdoption596:
    def __init__(self, path, adopter_key, witness_public, verifier_public,
                 enrollment_digest, expected_adoption_tip=ZERO):
        if not all(_hex64(v) for v in (enrollment_digest,expected_adoption_tip)):
            raise Hold('missing enrollment or externally retained adopter tip')
        self.path=str(path)
        self.key=adopter_key
        self.pk=public(adopter_key)
        self.witness_public=witness_public
        self.verifier_public=verifier_public
        self.enrollment_digest=enrollment_digest
        self.expected_tip=expected_adoption_tip
        self.lock=threading.RLock()
        with closing(sqlite3.connect(self.path,timeout=5)) as db:
            db.execute('PRAGMA synchronous=FULL')
            db.execute("""CREATE TABLE IF NOT EXISTS adoption596 (
                ordinal INTEGER PRIMARY KEY,
                previous TEXT NOT NULL,
                tip TEXT NOT NULL UNIQUE,
                predecessor_recovery_tip TEXT NOT NULL,
                adopted_recovery_tip TEXT NOT NULL UNIQUE,
                authorization_hash TEXT NOT NULL UNIQUE,
                probe_hash TEXT NOT NULL UNIQUE,
                recovered_receipt BLOB NOT NULL,
                signed_adoption BLOB NOT NULL)""")
            db.commit()
        self.audit()

    def _audit(self,db):
        rows=db.execute('SELECT ordinal,previous,tip,predecessor_recovery_tip,'
            'adopted_recovery_tip,authorization_hash,probe_hash,recovered_receipt,'
            'signed_adoption FROM adoption596 ORDER BY ordinal').fetchall()
        prior_adoption=ZERO
        prior_recovery=ZERO
        for ordinal,previous,tip,pred,successor,auth_hash,probe_hash,raw_recovery,raw in rows:
            try:
                recovery=json.loads(raw_recovery)
                signed=json.loads(raw)
                body=signed['body']
                expected={
                    'protocol':PROTO,'ordinal':ordinal,
                    'previous_adoption_tip':prior_adoption,
                    'predecessor_recovery_tip':pred,
                    'adopted_recovery_tip':successor,
                    'authorization_hash':auth_hash,
                    'probe_hash':probe_hash,
                    'recovery_receipt_sha256':hashlib.sha256(raw_recovery).hexdigest(),
                    'enrollment_digest':self.enrollment_digest,
                    'witness_public':self.witness_public,
                    'verifier_public':self.verifier_public}
                if (ordinal!=rows.index((ordinal,previous,tip,pred,successor,auth_hash,probe_hash,raw_recovery,raw))+1
                    or previous!=prior_adoption
                    or pred!=prior_recovery
                    or any(not _hex64(v) for v in (tip,pred,successor,auth_hash,probe_hash))
                    or successor==pred
                    or digest(recovery)!=successor
                    or canonical(recovery)!=raw_recovery or canonical(signed)!=raw
                    or not verify(self.witness_public,recovery['body'],recovery['signature'])
                    or body!=expected or not verify(self.pk,body,signed['signature'])
                    or digest(signed)!=tip):
                    raise Hold('altered adopted recovery succession')
                prior_adoption=tip
                prior_recovery=successor
            except (KeyError,ValueError,TypeError,IndexError) as exc:
                raise Hold('malformed adopted recovery evidence') from exc
        if prior_adoption!=self.expected_tip:
            raise Hold('external adopter highwater mismatch')
        return {'count':len(rows),'adoption_tip':prior_adoption,
                'recovery_tip':prior_recovery}

    def audit(self):
        with self.lock,closing(sqlite3.connect(self.path,timeout=5)) as db:
            return self._audit(db)

    def adopt(self,original_authorization,probe,readback_result,
              expected_adoption_tip,expected_predecessor_recovery_tip):
        """Validate source-signed evidence then commit an adopter-signed successor."""
        if (expected_adoption_tip!=self.expected_tip
            or not _hex64(expected_predecessor_recovery_tip)):
            raise Hold('stale or absent external adoption predecessor')
        try:
            p=probe['body'];a=original_authorization['body']
            if (not verify(self.verifier_public,p,probe['signature'])
                or not verify(self.verifier_public,a,original_authorization['signature'])
                or p.get('enrollment_digest')!=self.enrollment_digest
                or a.get('enrollment_digest')!=self.enrollment_digest
                or p.get('retained_predecessor_recovery_tip')!=expected_predecessor_recovery_tip
                or a.get('expected_recovery_tip')!=expected_predecessor_recovery_tip):
                raise Hold('untrusted predecessor authorization')
            successor=verify_probe(probe,original_authorization,
                                   readback_result,self.witness_public,
                                   expected_predecessor_recovery_tip)
            raw_recovery=canonical(readback_result['original_recovery_certificate'])
            if not _hex64(successor):
                raise Hold('invalid recovered successor digest')
        except (KeyError,ValueError,TypeError) as exc:
            raise Hold('malformed signed recovery readback') from exc
        with self.lock,closing(sqlite3.connect(self.path,timeout=5)) as db:
            db.execute('PRAGMA synchronous=FULL')
            db.execute('BEGIN IMMEDIATE')
            state=self._audit(db)
            if state['recovery_tip']!=expected_predecessor_recovery_tip:
                raise Hold('recovery succession gap or fork')
            if db.execute('SELECT 1 FROM adoption596 WHERE adopted_recovery_tip=? OR '
                          'authorization_hash=? OR probe_hash=?',
                          (successor,digest(original_authorization),digest(probe))).fetchone():
                raise Hold('replayed recovery adoption')
            body={'protocol':PROTO,'ordinal':state['count']+1,
                'previous_adoption_tip':state['adoption_tip'],
                'predecessor_recovery_tip':expected_predecessor_recovery_tip,
                'adopted_recovery_tip':successor,
                'authorization_hash':digest(original_authorization),
                'probe_hash':digest(probe),
                'recovery_receipt_sha256':hashlib.sha256(raw_recovery).hexdigest(),
                'enrollment_digest':self.enrollment_digest,
                'witness_public':self.witness_public,
                'verifier_public':self.verifier_public}
            certificate=certified(self.key,body)
            tip=digest(certificate)
            db.execute('INSERT INTO adoption596 VALUES(?,?,?,?,?,?,?,?,?)',(
                state['count']+1,state['adoption_tip'],tip,
                expected_predecessor_recovery_tip,successor,
                digest(original_authorization),digest(probe),
                raw_recovery,canonical(certificate)))
            self._interrupt('before_adoption_commit')
            db.commit()
            self.expected_tip=tip
            return certificate

    def _interrupt(self,point):
        return None


def verify_adoption(receipt,adopter_public,expected_predecessor_adoption_tip,
                    expected_predecessor_recovery_tip,original_authorization,
                    probe,readback_result,witness_public,enrollment_digest):
    """Verify at a separate caller trust boundary, no database access."""
    try:
        body=receipt['body']
        successor=verify_probe(probe,original_authorization,readback_result,
                               witness_public,expected_predecessor_recovery_tip)
        original=canonical(readback_result['original_recovery_certificate'])
        if (body.get('protocol')!=PROTO
            or body.get('previous_adoption_tip')!=expected_predecessor_adoption_tip
            or body.get('predecessor_recovery_tip')!=expected_predecessor_recovery_tip
            or body.get('adopted_recovery_tip')!=successor
            or body.get('authorization_hash')!=digest(original_authorization)
            or body.get('probe_hash')!=digest(probe)
            or body.get('recovery_receipt_sha256')!=hashlib.sha256(original).hexdigest()
            or body.get('enrollment_digest')!=enrollment_digest
            or body.get('witness_public')!=witness_public
            or not verify(adopter_public,body,receipt['signature'])):
            raise Hold('untrusted externally adopted recovery')
        return digest(receipt)
    except (KeyError,TypeError,ValueError) as exc:
        raise Hold('malformed external adoption certificate') from exc
