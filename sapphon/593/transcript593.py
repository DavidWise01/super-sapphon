"""SAPPHON-593: signed, one-use readback transcript chain.

A separately retained transcript tip is REQUIRED on every restart. The signed
challenge response and its transcript certificate commit in ONE SQLite txn.
Same-admin witness control and physical durability remain AUTHORITY HOLD.
"""
import hashlib
import json
import sqlite3
from contextlib import closing

from succession492 import Hold, ZERO, canonical, certified, digest, verify
from witness592 import Witness592, PROTO as READBACK_PROTO, _hex64

PROTO = 'SAPPHON-593-signed-readback-transcript-v1'


class TranscriptWitness593(Witness592):
    def __init__(self, path, witness_key, checkpoint_public, verifier_public,
                 enrollment_digest, expected_witness_tip=ZERO,
                 expected_transcript_tip=ZERO):
        if not _hex64(expected_transcript_tip):
            raise Hold('missing externally retained transcript highwater')
        self.expected_transcript_tip = expected_transcript_tip
        # Install table before the superclass invokes dynamically dispatched audit.
        with closing(sqlite3.connect(str(path), timeout=5)) as db:
            db.execute('PRAGMA synchronous=FULL')
            db.execute("""CREATE TABLE IF NOT EXISTS witness_transcript593 (
                ordinal INTEGER PRIMARY KEY, nonce TEXT NOT NULL UNIQUE,
                request_hash TEXT NOT NULL UNIQUE,
                previous TEXT NOT NULL, tip TEXT NOT NULL UNIQUE,
                receipt BLOB NOT NULL)""")
            db.commit()
        super().__init__(path, witness_key, checkpoint_public, verifier_public,
                         enrollment_digest, expected_witness_tip)

    def _audit(self, db):
        state = super()._audit(db)
        rows = db.execute('SELECT ordinal,nonce,request_hash,previous,tip,receipt '
                          'FROM witness_transcript593 ORDER BY ordinal').fetchall()
        base = db.execute('SELECT nonce,request_hash,response '
                          'FROM witness_challenges592').fetchall()
        base_by_nonce = {r[0]: r for r in base}
        if len(rows) != len(base) or len(base_by_nonce) != len(base):
            raise Hold('missing or extra signed readback transcript')
        prev = ZERO
        observed = set()
        for ordinal, nonce, request_hash, previous, tip, raw in rows:
            try:
                cert = json.loads(raw)
                b = cert['body']
                source = base_by_nonce.get(nonce)
                if source is None:
                    raise Hold('orphan signed readback transcript')
                response = source[2]
                expected = {
                    'protocol': PROTO,
                    'ordinal': len(observed) + 1,
                    'nonce': nonce,
                    'request_hash': request_hash,
                    'response_sha256': hashlib.sha256(response).hexdigest(),
                    'previous_transcript_tip': prev,
                    'witness_tip': json.loads(response)['body']['witness_tip'],
                    'enrollment_digest': self.enrollment_digest
                }
                if (ordinal != len(observed) + 1
                    or nonce in observed or previous != prev
                    or not _hex64(nonce) or not _hex64(request_hash)
                    or request_hash != source[1]
                    or b != expected or canonical(cert) != raw
                    or not verify(self.pk, b, cert['signature'])
                    or tip != digest(cert)):
                    raise Hold('altered transcript commitment')
                observed.add(nonce)
                prev = tip
            except (KeyError, ValueError, TypeError, IndexError) as exc:
                raise Hold('malformed transcript commitment') from exc
        if prev != self.expected_transcript_tip:
            raise Hold('external transcript highwater differs')
        return {**state, 'transcript_count': len(rows), 'transcript_tip': prev}

    def readback(self, challenge):
        try:
            body = challenge['body']
            if (not isinstance(body, dict) or body.get('protocol') != READBACK_PROTO
                or body.get('operation') != 'readback'
                or not _hex64(body.get('nonce'))
                or body.get('expected_witness_tip') != self.expected_tip
                or body.get('enrollment_digest') != self.enrollment_digest
                or not verify(self.verifier_public, body, challenge['signature'])):
                raise Hold('untrusted witness readback challenge')
        except (KeyError, TypeError, ValueError) as exc:
            raise Hold('malformed witness readback challenge') from exc

        with self.lock, closing(sqlite3.connect(self.path, timeout=5)) as db:
            db.execute('PRAGMA synchronous=FULL')
            db.execute('BEGIN IMMEDIATE')
            state = self._audit(db)
            if state['ordinal'] == 0:
                raise Hold('no enrolled checkpoint to read back')
            if db.execute('SELECT 1 FROM witness_challenges592 WHERE nonce=?',
                          (body['nonce'],)).fetchone():
                raise Hold('replayed one-use readback nonce')
            response = certified(self.key, {
                'protocol': READBACK_PROTO, 'operation': 'readback',
                'nonce': body['nonce'], 'request_hash': digest(challenge),
                'witness_tip': state['witness_tip'],
                'checkpoint_digest': state['checkpoint_digest'],
                'ordinal': state['ordinal']})
            raw_response = canonical(response)
            db.execute('INSERT INTO witness_challenges592 VALUES(?,?,?)',
                       (body['nonce'], digest(challenge), raw_response))
            entry = certified(self.key, {
                'protocol': PROTO,
                'ordinal': state['transcript_count'] + 1,
                'nonce': body['nonce'], 'request_hash': digest(challenge),
                'response_sha256': hashlib.sha256(raw_response).hexdigest(),
                'previous_transcript_tip': state['transcript_tip'],
                'witness_tip': state['witness_tip'],
                'enrollment_digest': self.enrollment_digest})
            new_tip = digest(entry)
            db.execute('INSERT INTO witness_transcript593 VALUES(?,?,?,?,?,?)',
                       (state['transcript_count'] + 1, body['nonce'],
                        digest(challenge), state['transcript_tip'], new_tip,
                        canonical(entry)))
            self._interrupt('before_transcript_commit')
            # Commit the response and consumed nonce atomically with chain entry.
            db.commit()
            self.expected_transcript_tip = new_tip
            return {'response': response, 'transcript_certificate': entry,
                    'transcript_tip': new_tip}

    def verify_response(self, challenge, result, retained_tip):
        """Use the independently retained highwater to reject replays/substitutions."""
        from witness592 import verify_readback
        if not _hex64(retained_tip) or retained_tip != result.get('transcript_tip'):
            raise Hold('wrong retained transcript tip')
        entry = result['transcript_certificate']
        response = result['response']
        b = entry['body']
        if (digest(entry) != retained_tip or b.get('protocol') != PROTO
            or b.get('nonce') != challenge['body']['nonce']
            or b.get('request_hash') != digest(challenge)
            or b.get('response_sha256') != hashlib.sha256(canonical(response)).hexdigest()
            or not verify(self.pk, b, entry['signature'])):
            raise Hold('invalid signed transcript response')
        state = self.audit()
        if state['transcript_tip'] != retained_tip:
            raise Hold('transcript no longer matches retained highwater')
        return verify_readback(challenge, response, self.pk, self.expected_tip,
                               state['checkpoint_digest'])
