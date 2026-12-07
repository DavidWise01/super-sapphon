"""SAPPHON-598: separately signed one-use recovered-adoption highwater.

The acceptance certificate and consumed readback challenge are one SQLite
transaction. It is a *reference implementation*, not proof of independent
administration, independent checkpoint retention, or physical durability.

Accept only a verified SAPPHON-597 result and its ORIGINAL SAPPHON-596
certificate. Never reconstruct an original or write to the adopter journal.
"""
import hashlib
import json
import sqlite3
import threading
from contextlib import closing

from succession492 import Hold, ZERO, canonical, certified, digest, public, verify
from witness592 import _hex64
from readback597 import verify_recovered_adoption, PROTO as READBACK_PROTO
from adoption596 import PROTO as ADOPTION_PROTO

PROTO = 'SAPPHON-598-external-adoption-highwater-v1'


class ExternalAcceptance598:
    def __init__(self, path, keeper_key, adopter_public, verifier_public,
                 enrollment_digest, expected_acceptance_tip=ZERO):
        if not all(_hex64(v) for v in (enrollment_digest, expected_acceptance_tip)):
            raise Hold('missing external enrollment or acceptance highwater')
        self.path = str(path)
        self.key = keeper_key
        self.pk = public(keeper_key)
        self.adopter_public = adopter_public
        self.verifier_public = verifier_public
        self.enrollment_digest = enrollment_digest
        self.expected_tip = expected_acceptance_tip
        self.lock = threading.RLock()
        with closing(sqlite3.connect(self.path, timeout=5)) as db:
            db.execute('PRAGMA synchronous=FULL')
            db.execute("""CREATE TABLE IF NOT EXISTS accepted598 (
                ordinal INTEGER PRIMARY KEY,
                previous TEXT NOT NULL,
                tip TEXT NOT NULL UNIQUE,
                predecessor_adoption_tip TEXT NOT NULL,
                adopted_tip TEXT NOT NULL UNIQUE,
                challenge_nonce TEXT NOT NULL UNIQUE,
                challenge_hash TEXT NOT NULL UNIQUE,
                original_adoption BLOB NOT NULL,
                readback_envelope BLOB NOT NULL,
                receipt BLOB NOT NULL)""")
            db.commit()
        self.audit()

    def _audit(self, db):
        rows = db.execute(
            'SELECT ordinal,previous,tip,predecessor_adoption_tip,adopted_tip,'
            'challenge_nonce,challenge_hash,original_adoption,readback_envelope,receipt '
            'FROM accepted598 ORDER BY ordinal').fetchall()
        previous = ZERO
        predecessor_adoption = ZERO
        for n, (ordinal, prior, tip, predecessor, adopted, nonce, challenge_hash,
                original_raw, envelope_raw, receipt_raw) in enumerate(rows, 1):
            try:
                original = json.loads(original_raw)
                envelope = json.loads(envelope_raw)
                cert = json.loads(receipt_raw)
                body = cert['body']
                expected = {
                    'protocol': PROTO, 'operation': 'accept',
                    'ordinal': n, 'previous_acceptance_tip': previous,
                    'predecessor_adoption_tip': predecessor,
                    'adopted_tip': adopted, 'challenge_nonce': nonce,
                    'challenge_hash': challenge_hash,
                    'original_sha256': hashlib.sha256(original_raw).hexdigest(),
                    'readback_sha256': hashlib.sha256(envelope_raw).hexdigest(),
                    'enrollment_digest': self.enrollment_digest,
                    'adopter_public': self.adopter_public,
                    'verifier_public': self.verifier_public
                }
                ob = original['body']
                eb = envelope['body']
                if (ordinal != n or prior != previous or predecessor != predecessor_adoption
                    or any(not _hex64(x) for x in
                           (tip, predecessor, adopted, nonce, challenge_hash))
                    or canonical(original) != original_raw
                    or canonical(envelope) != envelope_raw
                    or canonical(cert) != receipt_raw
                    or digest(original) != adopted
                    or ob.get('protocol') != ADOPTION_PROTO
                    or ob.get('previous_adoption_tip') != predecessor
                    or ob.get('enrollment_digest') != self.enrollment_digest
                    or not verify(self.adopter_public, ob, original['signature'])
                    or eb.get('protocol') != READBACK_PROTO
                    or eb.get('operation') != 'recover_adoption_result'
                    or eb.get('query_nonce') != nonce
                    or eb.get('query_hash') != challenge_hash
                    or eb.get('committed_adoption_tip') != adopted
                    or eb.get('predecessor_adoption_tip') != predecessor
                    or eb.get('original_adoption_sha256') != hashlib.sha256(original_raw).hexdigest()
                    or eb.get('enrollment_digest') != self.enrollment_digest
                    or not verify(self.adopter_public, eb, envelope['signature'])
                    or body != expected
                    or not verify(self.pk, body, cert['signature'])
                    or digest(cert) != tip):
                    raise Hold('historical external acceptance evidence altered')
                previous = tip
                predecessor_adoption = adopted
            except (KeyError, ValueError, TypeError, IndexError) as exc:
                raise Hold('malformed historical external acceptance') from exc
        if previous != self.expected_tip:
            raise Hold('externally retained acceptance tip differs')
        return {'count': len(rows), 'acceptance_tip': previous,
                'adoption_tip': predecessor_adoption}

    def audit(self):
        with self.lock, closing(sqlite3.connect(self.path, timeout=5)) as db:
            return self._audit(db)

    def accept(self, original_query, recovered, expected_acceptance_tip,
               expected_predecessor_adoption_tip):
        """Spend one signed readback nonce while admitting its original adoption."""
        if (expected_acceptance_tip != self.expected_tip
            or not _hex64(expected_predecessor_adoption_tip)):
            raise Hold('stale externally retained acceptance predecessor')
        try:
            query_body = original_query['body']
            if (query_body.get('protocol') != READBACK_PROTO
                or query_body.get('operation') != 'recover_adoption'
                or not _hex64(query_body.get('nonce'))
                or query_body.get('enrollment_digest') != self.enrollment_digest
                or query_body.get('expected_predecessor_adoption_tip') !=
                    expected_predecessor_adoption_tip
                or not verify(self.verifier_public, query_body,
                              original_query['signature'])):
                raise Hold('untrusted adoption readback query')
            adopted_tip = verify_recovered_adoption(
                original_query, recovered, self.adopter_public,
                expected_predecessor_adoption_tip, self.enrollment_digest)
            original_raw = canonical(recovered['original_adoption'])
            envelope_raw = canonical(recovered['probe_response'])
        except (KeyError, ValueError, TypeError) as exc:
            raise Hold('malformed original adoption readback') from exc

        with self.lock, closing(sqlite3.connect(self.path, timeout=5)) as db:
            db.execute('PRAGMA synchronous=FULL')
            db.execute('BEGIN IMMEDIATE')
            state = self._audit(db)
            if state['adoption_tip'] != expected_predecessor_adoption_tip:
                raise Hold('adoption ancestry fork or gap')
            if db.execute('SELECT 1 FROM accepted598 WHERE challenge_nonce=? '
                          'OR challenge_hash=? OR adopted_tip=?',
                          (query_body['nonce'], digest(original_query),
                           adopted_tip)).fetchone():
                raise Hold('readback nonce or adoption already consumed')
            body = {
                'protocol': PROTO, 'operation': 'accept',
                'ordinal': state['count'] + 1,
                'previous_acceptance_tip': state['acceptance_tip'],
                'predecessor_adoption_tip': expected_predecessor_adoption_tip,
                'adopted_tip': adopted_tip,
                'challenge_nonce': query_body['nonce'],
                'challenge_hash': digest(original_query),
                'original_sha256': hashlib.sha256(original_raw).hexdigest(),
                'readback_sha256': hashlib.sha256(envelope_raw).hexdigest(),
                'enrollment_digest': self.enrollment_digest,
                'adopter_public': self.adopter_public,
                'verifier_public': self.verifier_public}
            cert = certified(self.key, body)
            tip = digest(cert)
            db.execute('INSERT INTO accepted598 VALUES(?,?,?,?,?,?,?,?,?,?)',
                       (state['count'] + 1, state['acceptance_tip'], tip,
                        expected_predecessor_adoption_tip, adopted_tip,
                        query_body['nonce'], digest(original_query),
                        original_raw, envelope_raw, canonical(cert)))
            self._interrupt('before_acceptance_commit')
            db.commit()
            self.expected_tip = tip
            return cert

    def _interrupt(self, point):
        return None


def verify_acceptance(receipt, keeper_public, adopter_public, query,
                      recovered, retained_previous_acceptance_tip,
                      retained_previous_adoption_tip, enrollment_digest):
    """Verify documentary evidence independently of the keeper's journal."""
    try:
        body = receipt['body']
        if (not _hex64(retained_previous_acceptance_tip)
            or not _hex64(retained_previous_adoption_tip)):
            raise Hold('missing retained predecessor highwaters')
        adopted = verify_recovered_adoption(
            query, recovered, adopter_public, retained_previous_adoption_tip,
            enrollment_digest)
        raw_original = canonical(recovered['original_adoption'])
        raw_envelope = canonical(recovered['probe_response'])
        if (body.get('protocol') != PROTO or body.get('operation') != 'accept'
            or body.get('previous_acceptance_tip') != retained_previous_acceptance_tip
            or body.get('predecessor_adoption_tip') != retained_previous_adoption_tip
            or body.get('adopted_tip') != adopted
            or body.get('challenge_nonce') != query['body']['nonce']
            or body.get('challenge_hash') != digest(query)
            or body.get('original_sha256') != hashlib.sha256(raw_original).hexdigest()
            or body.get('readback_sha256') != hashlib.sha256(raw_envelope).hexdigest()
            or body.get('enrollment_digest') != enrollment_digest
            or body.get('adopter_public') != adopter_public
            or not verify(keeper_public, body, receipt['signature'])):
            raise Hold('untrusted external adoption acceptance')
        return digest(receipt)
    except (KeyError, TypeError, ValueError) as exc:
        raise Hold('malformed external acceptance certificate') from exc
