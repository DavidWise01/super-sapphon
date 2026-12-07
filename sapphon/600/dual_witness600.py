"""SAPPHON-600: two separately pinned witness journals for signed 598 evidence.

Reference implementation. Different files/keys do not prove different operators.
External highwaters and key enrollment must be independently retained.
"""
import hashlib
import json
import sqlite3
from pathlib import Path
from contextlib import closing
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.exceptions import InvalidSignature

ZERO = '0' * 64
PROTO = 'SAPPHON-600-dual-witness-v1'
ACCEPT_598 = 'SAPPHON-598-external-adoption-highwater-v1'

class Hold(Exception):
    pass


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=False).encode('utf-8')


def sha(value):
    return hashlib.sha256(value if isinstance(value, bytes) else canonical(value)).hexdigest()


def hex64(s):
    return isinstance(s, str) and len(s) == 64 and all(ch in '0123456789abcdef' for ch in s)


def pub(key):
    from cryptography.hazmat.primitives import serialization
    return key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()


def sign(key, body):
    return {'body':body, 'signature':key.sign(canonical(body)).hex()}


def checked(cert, public_hex):
    try:
        if not isinstance(cert, dict) or set(cert) != {'body', 'signature'}:
            raise Hold('certificate shape')
        if not hex64(public_hex):
            raise Hold('missing enrolled key')
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(public_hex)).verify(
            bytes.fromhex(cert['signature']), canonical(cert['body']))
        return cert['body']
    except (KeyError, TypeError, ValueError, InvalidSignature) as e:
        raise Hold('signature or certificate invalid') from e


def source_acceptance(cert, keeper_public, enrollment):
    body = checked(cert, keeper_public)
    if (body.get('protocol') != ACCEPT_598 or body.get('operation') != 'accept'
        or body.get('enrollment_digest') != enrollment
        or type(body.get('ordinal')) is not int or body['ordinal'] < 1
        or not all(hex64(body.get(k)) for k in
             ('previous_acceptance_tip', 'predecessor_adoption_tip', 'adopted_tip',
              'challenge_nonce', 'challenge_hash', 'original_sha256', 'readback_sha256'))):
        raise Hold('wrong original 598 evidence')
    return body


class Witness600:
    def __init__(self, path, identity, signing_key, keeper_public, enrollment,
                 expected_tip=ZERO):
        if not identity or not isinstance(identity, str) or len(identity) > 64:
            raise Hold('invalid enrolled witness identity')
        if not all(hex64(v) for v in (keeper_public, enrollment, expected_tip)):
            raise Hold('missing trusted enrollment or external highwater')
        self.path = Path(path)
        self.identity = identity
        self.key = signing_key
        self.pk = pub(signing_key)
        self.keeper_public = keeper_public
        self.enrollment = enrollment
        self.expected_tip = expected_tip
        with closing(sqlite3.connect(self.path, timeout=5)) as db:
            db.execute('PRAGMA synchronous=FULL')
            db.execute('''CREATE TABLE IF NOT EXISTS witness600 (
                ordinal INTEGER PRIMARY KEY, previous TEXT NOT NULL,
                tip TEXT NOT NULL UNIQUE, original BLOB NOT NULL,
                receipt BLOB NOT NULL)''')
            db.commit()
        self.audit()

    def _audit(self, db, expected_tip):
        rows = db.execute('SELECT ordinal,previous,tip,original,receipt FROM witness600 ORDER BY ordinal').fetchall()
        previous = ZERO
        last_original = ZERO
        for ordinal,(index, prior, tip, original_raw, receipt_raw) in enumerate(rows, 1):
            try:
                original = json.loads(original_raw)
                receipt = json.loads(receipt_raw)
                source = source_acceptance(original, self.keeper_public, self.enrollment)
                b = checked(receipt, self.pk)
                expected = dict(protocol=PROTO, identity=self.identity, ordinal=ordinal,
                    previous_witness_tip=previous, source_tip=sha(original),
                    source_previous_tip=source['previous_acceptance_tip'],
                    source_ordinal=source['ordinal'], enrollment_digest=self.enrollment,
                    keeper_public=self.keeper_public, witness_public=self.pk,
                    original_sha256=sha(original_raw))
                if (index != ordinal or prior != previous or tip != sha(receipt)
                    or canonical(original) != original_raw or canonical(receipt) != receipt_raw
                    or b != expected):
                    raise Hold('altered witness history')
                if ordinal > 1 and source['previous_acceptance_tip'] != last_original:
                    raise Hold('source succession broken')
                previous = tip
                last_original = sha(original)
            except (ValueError, TypeError, KeyError) as e:
                raise Hold('malformed witnessed evidence') from e
        if previous != expected_tip:
            raise Hold('witness rollback / unretained highwater')
        return {'count':len(rows), 'witness_tip':previous, 'source_tip':last_original}

    def audit(self):
        with closing(sqlite3.connect(self.path, timeout=5)) as db:
            return self._audit(db, self.expected_tip)

    def observe(self, original, expected_previous_tip):
        source = source_acceptance(original, self.keeper_public, self.enrollment)
        if expected_previous_tip != self.expected_tip:
            raise Hold('stale witness predecessor')
        with closing(sqlite3.connect(self.path, timeout=5)) as db:
            db.execute('PRAGMA synchronous=FULL')
            db.execute('BEGIN IMMEDIATE')
            state = self._audit(db, self.expected_tip)
            if source['ordinal'] != state['count'] + 1:
                raise Hold('source ordinal mismatch')
            if source['previous_acceptance_tip'] != state['source_tip']:
                raise Hold('source branch or gap')
            original_raw = canonical(original)
            body = dict(protocol=PROTO, identity=self.identity, ordinal=state['count'] + 1,
                previous_witness_tip=state['witness_tip'], source_tip=sha(original),
                source_previous_tip=source['previous_acceptance_tip'],
                source_ordinal=source['ordinal'], enrollment_digest=self.enrollment,
                keeper_public=self.keeper_public, witness_public=self.pk,
                original_sha256=sha(original_raw))
            receipt = sign(self.key, body)
            tip = sha(receipt)
            db.execute('INSERT INTO witness600 VALUES(?,?,?,?,?)',
                       (state['count'] + 1, state['witness_tip'],tip,original_raw,canonical(receipt)))
            self.interrupt('before_commit')
            db.commit()
            self.expected_tip = tip
            return receipt

    def interrupt(self, point):
        pass


def verify_dual(original, witness_a, witness_b, keeper_public, enrollment,
                expected_a, expected_b, identity_a, identity_b,
                expected_source_tip, enrolled_public_a, enrolled_public_b):
    """Caller pins both witness keys and their external journal digests."""
    if (identity_a == identity_b or enrolled_public_a == enrolled_public_b
        or not hex64(enrolled_public_a) or not hex64(enrolled_public_b)):
        raise Hold('witness identities or enrolled keys not distinct')
    if not all(isinstance(w, dict) and isinstance(w.get('body'), dict)
               for w in (witness_a, witness_b)):
        raise Hold('missing witness certificate')
    source_acceptance(original, keeper_public, enrollment)
    source_tip = sha(original)
    for witness, expected, identity, enrolled in (
            (witness_a, expected_a, identity_a, enrolled_public_a),
            (witness_b, expected_b, identity_b, enrolled_public_b)):
        b = checked(witness, enrolled)
        if (not hex64(expected) or sha(witness) != expected
            or b.get('protocol') != PROTO or b.get('identity') != identity
            or b.get('witness_public') != enrolled
            or b.get('source_tip') != source_tip
            or b.get('source_ordinal') != original['body']['ordinal']
            or b.get('source_previous_tip') != original['body']['previous_acceptance_tip']
            or b.get('original_sha256') != sha(canonical(original))
            or b.get('keeper_public') != keeper_public
            or b.get('enrollment_digest') != enrollment):
            raise Hold('witness missing, stale, or divergent')
    if source_tip != expected_source_tip:
        raise Hold('source acceptance highwater not independently retained')
    return {'source_tip':source_tip, 'witness_a_tip':expected_a,
            'witness_b_tip':expected_b, 'documentary_parity':True,
            'independent_custody_qualified':False}
