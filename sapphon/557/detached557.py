"""SAPPHON-557: signed detached-operator historical floor readback reference.

The verifier must receive the operator public key and exact initial escrow digest
through an out-of-band trusted channel. A separate process is simulated in tests,
not an independently managed machine. This module never confers authority by itself.
"""
import json
import sqlite3
from contextlib import contextmanager
from pathlib import Path
from succession492 import Hold, ZERO, canonical, digest, certified, public, verify

PROTOCOL = 'SAPPHON-557-detached-operator-v1'

class DetachedOperator557:
    def __init__(self, path, signer, pinned_operator_public, trusted_escrow_tip, origin_public):
        self.path = Path(path)
        self.signer = signer
        self.operator_public = pinned_operator_public
        self.trusted_tip = trusted_escrow_tip
        self.origin_public = origin_public
        if public(signer) != pinned_operator_public:
            raise Hold('operator signing key does not match enrolled key')
        if not all(isinstance(x, str) and len(x) == 64 for x in
                   (trusted_escrow_tip, origin_public, pinned_operator_public)):
            raise Hold('invalid detached provisioning')
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self._db() as db:
            db.execute('CREATE TABLE IF NOT EXISTS floor (id INTEGER PRIMARY KEY CHECK(id=1), certificate TEXT NOT NULL)')
            db.execute('CREATE TABLE IF NOT EXISTS consumed (nonce TEXT PRIMARY KEY, response TEXT NOT NULL)')
        self.audit()

    @contextmanager
    def _db(self):
        db = sqlite3.connect(self.path, isolation_level=None, timeout=15)
        try:
            db.execute('PRAGMA synchronous=FULL')
            yield db
        finally:
            db.close()

    def audit(self):
        with self._db() as db:
            rows = db.execute('SELECT id,certificate FROM floor').fetchall()
            used = db.execute('SELECT nonce,response FROM consumed').fetchall()
        if len(rows) > 1:
            raise Hold('multiple detached genesis records')
        cert = None
        if rows:
            n, raw = rows[0]
            try: cert = json.loads(raw)
            except (TypeError, ValueError) as e: raise Hold('corrupt detached floor') from e
            if (n != 1 or canonical(cert).decode() != raw or
                digest(cert) != self.trusted_tip or
                not verify(self.operator_public, cert.get('body', {}), cert.get('signature', ''))):
                raise Hold('detached floor altered or rolled back')
        for nonce, raw in used:
            try: response = json.loads(raw)
            except (ValueError, TypeError) as e: raise Hold('corrupt consumed challenge') from e
            b = response.get('body', {})
            if (not isinstance(nonce, str) or len(nonce) < 16 or
                canonical(response).decode() != raw or
                b.get('nonce') != nonce or b.get('protocol') != PROTOCOL or
                b.get('escrow_tip') != self.trusted_tip or
                not verify(self.operator_public, b, response.get('signature', ''))):
                raise Hold('corrupt or substituted challenge history')
        return cert

    def enroll(self, original_escrow_certificate):
        if (digest(original_escrow_certificate) != self.trusted_tip or
            not verify(self.operator_public, original_escrow_certificate.get('body', {}), original_escrow_certificate.get('signature', ''))):
            raise Hold('not the separately provisioned original certificate')
        with self._db() as db:
            db.execute('BEGIN IMMEDIATE')
            try:
                row = db.execute('SELECT certificate FROM floor WHERE id=1').fetchone()
                if row:
                    if row[0] != canonical(original_escrow_certificate).decode():
                        raise Hold('conflicting enrollment')
                else:
                    db.execute('INSERT INTO floor VALUES (1,?)', (canonical(original_escrow_certificate).decode(),))
                db.execute('COMMIT')
            except BaseException:
                db.execute('ROLLBACK')
                raise
        self.audit()

    def challenge(self, signed_request):
        request = signed_request.get('body', {})
        nonce = request.get('nonce')
        if (request.get('protocol') != PROTOCOL or not isinstance(nonce, str) or
            len(nonce) < 16 or request.get('expected_tip') != self.trusted_tip or
            not verify(self.origin_public, request, signed_request.get('signature', ''))):
            raise Hold('invalid originating challenge')
        self.audit()
        with self._db() as db:
            db.execute('BEGIN IMMEDIATE')
            try:
                original = db.execute('SELECT certificate FROM floor WHERE id=1').fetchone()
                if not original:
                    raise Hold('missing historical floor')
                if db.execute('SELECT 1 FROM consumed WHERE nonce=?', (nonce,)).fetchone():
                    raise Hold('replayed challenge')
                response = certified(self.signer, {'protocol': PROTOCOL, 'nonce': nonce,
                    'escrow_tip': self.trusted_tip, 'original_certificate': json.loads(original[0])})
                db.execute('INSERT INTO consumed VALUES (?,?)', (nonce,canonical(response).decode()))
                db.execute('COMMIT')
            except BaseException:
                db.execute('ROLLBACK')
                raise
        return response


def signed_challenge(origin_private, nonce, trusted_tip):
    return certified(origin_private, {'protocol': PROTOCOL, 'nonce': nonce, 'expected_tip': trusted_tip})

class IndependentVerifier557:
    def __init__(self, pinned_operator_public, pinned_escrow_tip):
        if not all(isinstance(v, str) and len(v) == 64 for v in (pinned_operator_public, pinned_escrow_tip)):
            raise Hold('missing immutable external verifier pins')
        self.operator_public = pinned_operator_public
        self.tip = pinned_escrow_tip
    def check(self, response, nonce, local_escrow_certificate=None):
        body = response.get('body', {})
        if (body.get('protocol') != PROTOCOL or body.get('nonce') != nonce or
            body.get('escrow_tip') != self.tip or
            digest(body.get('original_certificate')) != self.tip or
            not verify(self.operator_public, body, response.get('signature', '')) or
            not verify(self.operator_public, body['original_certificate'].get('body', {}),
                body['original_certificate'].get('signature', ''))):
            raise Hold('bad detached historical evidence')
        if local_escrow_certificate is not None and digest(local_escrow_certificate) != self.tip:
            raise Hold('origin history replacement or rollback')
        return True
