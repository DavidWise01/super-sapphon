"""SAPPHON-597 — authenticated read-only recovery of a committed adoption.

If a 596 adoption committed but its response was lost, return its *original*
signed certificate. A fresh signed envelope authenticates the new read-only
query; it does not create a second adoption or consume another nonce.

The caller must possess externally retained predecessor adoption AND recovery
highwaters. Independent custody and power-loss recovery remain HOLD.
"""
import hashlib
import json
import sqlite3
from contextlib import closing
from pathlib import Path

from succession492 import Hold, ZERO, canonical, certified, digest, public, verify
from witness592 import _hex64
from adoption596 import RecoveryAdoption596, verify_adoption

PROTO = 'SAPPHON-597-original-adoption-readback-v1'


def acquire_committed(adoption_path, original_authorization, original_probe,
                      original_readback, query, adopter_key, witness_public,
                      verifier_public, enrollment_digest,
                      retained_predecessor_adoption_tip,
                      retained_predecessor_recovery_tip):
    """Retrieve exactly one signed adoption beyond a trusted predecessor.

    Opens the existing file in SQLite read-only mode, preserving byte-identical
    canonical original evidence. No durable challenge is consumed by this query.
    """
    if not all(_hex64(x) for x in (
        enrollment_digest, retained_predecessor_adoption_tip,
        retained_predecessor_recovery_tip)):
        raise Hold('missing externally retained predecessor evidence')
    try:
        q = query['body']
        if (q.get('protocol') != PROTO or q.get('operation') != 'recover_adoption'
            or not _hex64(q.get('nonce'))
            or q.get('original_authorization_hash') != digest(original_authorization)
            or q.get('original_probe_hash') != digest(original_probe)
            or q.get('expected_predecessor_adoption_tip') != retained_predecessor_adoption_tip
            or q.get('expected_predecessor_recovery_tip') != retained_predecessor_recovery_tip
            or q.get('enrollment_digest') != enrollment_digest
            or not verify(verifier_public, q, query['signature'])):
            raise Hold('untrusted read-only adoption query')
        # The same original evidence was authenticated when initially adopted.
        recovered_tip = verify_adoption_source(
            original_authorization, original_probe, original_readback,
            witness_public, verifier_public, enrollment_digest,
            retained_predecessor_recovery_tip)
    except (KeyError, TypeError, ValueError) as exc:
        raise Hold('malformed read-only adoption query') from exc

    uri = Path(adoption_path).resolve().as_uri() + '?mode=ro'
    try:
        with closing(sqlite3.connect(uri, uri=True, timeout=5)) as db:
            db.execute('BEGIN')
            rows = db.execute(
                'SELECT ordinal,previous,tip,predecessor_recovery_tip,'
                'adopted_recovery_tip,authorization_hash,probe_hash,'
                'recovered_receipt,signed_adoption FROM adoption596 ORDER BY ordinal'
            ).fetchall()
            matches = [i + 1 for i, row in enumerate(rows)
                       if row[2] == retained_predecessor_adoption_tip]
            if retained_predecessor_adoption_tip == ZERO:
                base_count = 0
            elif len(matches) == 1:
                base_count = matches[0]
            else:
                raise Hold('adoption predecessor missing or ambiguous')
            if len(rows) != base_count + 1:
                raise Hold('not exactly one unacknowledged adoption')
            (ordinal, previous, observed_tip, prior_recovery, successor,
             auth_hash, probe_hash, raw_recovery, raw_adoption) = rows[-1]
            if (ordinal != base_count + 1
                or previous != retained_predecessor_adoption_tip
                or prior_recovery != retained_predecessor_recovery_tip
                or successor != recovered_tip
                or auth_hash != digest(original_authorization)
                or probe_hash != digest(original_probe)):
                raise Hold('original adoption provenance differs')
            # Reuse the 596 historical audit without opening a writable store.
            auditor = object.__new__(RecoveryAdoption596)
            auditor.pk = public(adopter_key)
            auditor.witness_public = witness_public
            auditor.verifier_public = verifier_public
            auditor.enrollment_digest = enrollment_digest
            auditor.expected_tip = observed_tip
            state = RecoveryAdoption596._audit(auditor, db)
            if (state['count'] != base_count + 1
                or state['adoption_tip'] != observed_tip
                or state['recovery_tip'] != recovered_tip):
                raise Hold('adoption ancestry audit mismatch')
            adopted = json.loads(raw_adoption)
            recovered = json.loads(raw_recovery)
            if (canonical(adopted) != raw_adoption
                or canonical(recovered) != raw_recovery
                or digest(adopted) != observed_tip
                or canonical(original_readback['original_recovery_certificate']) != raw_recovery
                or verify_adoption(adopted, public(adopter_key),
                    retained_predecessor_adoption_tip,
                    retained_predecessor_recovery_tip, original_authorization,
                    original_probe, original_readback, witness_public,
                    enrollment_digest) != observed_tip):
                raise Hold('original adopted certificate altered')
            # Only a new ephemeral probe envelope is signed. This method does
            # not INSERT/UPDATE/DELETE anything or spend a durable nonce.
            envelope = certified(adopter_key, {
                'protocol': PROTO, 'operation': 'recover_adoption_result',
                'query_nonce': q['nonce'], 'query_hash': digest(query),
                'predecessor_adoption_tip': retained_predecessor_adoption_tip,
                'committed_adoption_tip': observed_tip,
                'original_authorization_hash': auth_hash,
                'original_probe_hash': probe_hash,
                'original_adoption_sha256': hashlib.sha256(raw_adoption).hexdigest(),
                'original_recovery_sha256': hashlib.sha256(raw_recovery).hexdigest(),
                'enrollment_digest': enrollment_digest})
            db.rollback()
            return {'original_adoption': adopted,
                    'original_recovery_certificate': recovered,
                    'probe_response': envelope,
                    'committed_adoption_tip': observed_tip}
    except (sqlite3.DatabaseError, KeyError, TypeError, ValueError) as exc:
        raise Hold('committed adoption evidence unavailable') from exc


def verify_adoption_source(original_authorization, original_probe,
                           original_readback, witness_public, verifier_public,
                           enrollment_digest, predecessor_recovery_tip):
    """Authenticate the 594 authorization, 595 probe and signed source result."""
    from readback595 import verify_probe, PROTO as SOURCE_PROTO
    from recover594 import PROTO as RECOVERY_PROTO
    try:
        a = original_authorization['body']
        p = original_probe['body']
        if (a.get('protocol') != RECOVERY_PROTO
            or a.get('operation') != 'recover_original'
            or a.get('expected_recovery_tip') != predecessor_recovery_tip
            or a.get('enrollment_digest') != enrollment_digest
            or p.get('protocol') != SOURCE_PROTO
            or p.get('operation') != 'readback_committed'
            or p.get('retained_predecessor_recovery_tip') != predecessor_recovery_tip
            or p.get('enrollment_digest') != enrollment_digest
            or not verify(verifier_public, a, original_authorization['signature'])
            or not verify(verifier_public, p, original_probe['signature'])):
            raise Hold('untrusted original recovery source enrollment')
        return verify_probe(original_probe, original_authorization,
                            original_readback, witness_public,
                            predecessor_recovery_tip)
    except (KeyError, TypeError, ValueError) as exc:
        raise Hold('malformed original source evidence') from exc


def verify_recovered_adoption(query, result, adopter_public,
                              trusted_predecessor_adoption_tip,
                              expected_enrollment_digest):
    """Documentary remote verifier: persist resulting tip outside source store."""
    try:
        envelope = result['probe_response']
        body = envelope['body']
        original = result['original_adoption']
        recovery = result['original_recovery_certificate']
        if (body.get('protocol') != PROTO
            or body.get('operation') != 'recover_adoption_result'
            or body.get('query_nonce') != query['body']['nonce']
            or body.get('query_hash') != digest(query)
            or body.get('predecessor_adoption_tip') != trusted_predecessor_adoption_tip
            or body.get('committed_adoption_tip') != result['committed_adoption_tip']
            or body.get('committed_adoption_tip') != digest(original)
            or body.get('original_authorization_hash') != query['body']['original_authorization_hash']
            or body.get('original_probe_hash') != query['body']['original_probe_hash']
            or body.get('original_adoption_sha256') != hashlib.sha256(canonical(original)).hexdigest()
            or body.get('original_recovery_sha256') != hashlib.sha256(canonical(recovery)).hexdigest()
            or body.get('enrollment_digest') != expected_enrollment_digest
            or not verify(adopter_public, body, envelope['signature'])
            or not verify(adopter_public, original['body'], original['signature'])):
            raise Hold('untrusted original adoption readback')
        return result['committed_adoption_tip']
    except (KeyError, TypeError, ValueError) as exc:
        raise Hold('malformed original adoption readback') from exc
