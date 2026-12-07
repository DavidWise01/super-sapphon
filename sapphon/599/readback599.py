"""SAPPHON-599: exact committed keeper acceptance readback after lost delivery.

The SAPPHON-598 challenge is ALREADY consumed. This read-only operation
retrieves the original signed acceptance and does not re-consume it. A fresh
signed query envelope is not one-use; its nonce is bound cryptographically.
Independent historical retention and remote custodian administration: HOLD.
"""
import hashlib
import json
import sqlite3
from contextlib import closing
from pathlib import Path

from succession492 import Hold, ZERO, canonical, certified, digest, public, verify
from witness592 import _hex64
from accept598 import ExternalAcceptance598, verify_acceptance

PROTO = 'SAPPHON-599-original-keeper-acceptance-readback-v1'


def acquire_original(db_path, accepted_query, recovered_adoption, fresh_query,
                     keeper_key, adopter_public, verifier_public,
                     enrollment_digest, retained_predecessor_acceptance_tip,
                     retained_predecessor_adoption_tip):
    """Retrieve one exact committed acceptance successor; never create another.

    The separately retained predecessor tip must predate the lost acknowledgment.
    The original SAPPHON-598 challenge and SAPPHON-597 evidence are mandatory.
    """
    if not all(_hex64(v) for v in (
        enrollment_digest, retained_predecessor_acceptance_tip,
        retained_predecessor_adoption_tip)):
        raise Hold('missing retained acceptance or adoption predecessor')
    try:
        original = accepted_query['body']
        q = fresh_query['body']
        if (q.get('protocol') != PROTO
            or q.get('operation') != 'recover_committed_acceptance'
            or not _hex64(q.get('nonce'))
            or q.get('original_query_hash') != digest(accepted_query)
            or q.get('expected_previous_acceptance_tip') != retained_predecessor_acceptance_tip
            or q.get('expected_previous_adoption_tip') != retained_predecessor_adoption_tip
            or q.get('enrollment_digest') != enrollment_digest
            or not verify(verifier_public, q, fresh_query['signature'])
            or original.get('nonce') != recovered_adoption['probe_response']['body'].get('query_nonce')
            or not verify(verifier_public, original, accepted_query['signature'])):
            raise Hold('unauthenticated acceptance-recovery query')
        # Authenticate the original documentary evidence without trusting
        # a hash or adopting another certificate.
        adopted_tip = verify_acceptance_source(
            accepted_query, recovered_adoption, adopter_public, verifier_public,
            enrollment_digest, retained_predecessor_adoption_tip)
    except (KeyError, TypeError, ValueError) as exc:
        raise Hold('malformed acceptance recovery request') from exc

    uri = Path(db_path).resolve().as_uri() + '?mode=ro'
    try:
        with closing(sqlite3.connect(uri, uri=True, timeout=5)) as db:
            db.execute('BEGIN')
            rows = db.execute(
                'SELECT ordinal,previous,tip,predecessor_adoption_tip,adopted_tip,'
                'challenge_nonce,challenge_hash,original_adoption,'
                'readback_envelope,receipt FROM accepted598 ORDER BY ordinal'
            ).fetchall()
            if retained_predecessor_acceptance_tip == ZERO:
                base_count = 0
            else:
                matches = [index + 1 for index, row in enumerate(rows)
                           if row[2] == retained_predecessor_acceptance_tip]
                if len(matches) != 1:
                    raise Hold('unrecognized retained acceptance ancestor')
                base_count = matches[0]
            if len(rows) != base_count + 1:
                raise Hold('missing or multiple pending keeper acknowledgments')
            (ordinal, previous, candidate_tip, predecessor_adoption, accepted_adoption,
             challenge_nonce, challenge_hash, original_raw, envelope_raw, receipt_raw) = rows[-1]
            if (ordinal != base_count + 1
                or previous != retained_predecessor_acceptance_tip
                or predecessor_adoption != retained_predecessor_adoption_tip
                or accepted_adoption != adopted_tip
                or challenge_nonce != original['nonce']
                or challenge_hash != digest(accepted_query)):
                raise Hold('keeper acceptance is not the original committed successor')

            # Verify the complete keeper journal against this one observed tip,
            # without constructing a mutable keeper instance or altering the DB.
            verifier = object.__new__(ExternalAcceptance598)
            verifier.pk = public(keeper_key)
            verifier.adopter_public = adopter_public
            verifier.verifier_public = verifier_public
            verifier.enrollment_digest = enrollment_digest
            verifier.expected_tip = candidate_tip
            state = ExternalAcceptance598._audit(verifier, db)
            if (state['count'] != base_count + 1
                or state['acceptance_tip'] != candidate_tip
                or state['adoption_tip'] != adopted_tip):
                raise Hold('complete keeper history differs from recovered successor')

            original_adoption = json.loads(original_raw)
            original_envelope = json.loads(envelope_raw)
            acceptance = json.loads(receipt_raw)
            if (canonical(original_adoption) != original_raw
                or canonical(original_envelope) != envelope_raw
                or canonical(acceptance) != receipt_raw
                or original_adoption != recovered_adoption['original_adoption']
                or original_envelope != recovered_adoption['probe_response']
                or verify_acceptance(
                    acceptance, public(keeper_key), adopter_public, accepted_query,
                    recovered_adoption, retained_predecessor_acceptance_tip,
                    retained_predecessor_adoption_tip, enrollment_digest) != candidate_tip):
                raise Hold('original keeper evidence was altered')

            # Only this response envelope is new, not a keeper acceptance or
            # another consumed SAPPHON-598 challenge.
            response = certified(keeper_key, {
                'protocol': PROTO,
                'operation': 'original_acceptance_result',
                'nonce': q['nonce'],
                'query_hash': digest(fresh_query),
                'original_query_hash': digest(accepted_query),
                'previous_acceptance_tip': retained_predecessor_acceptance_tip,
                'committed_acceptance_tip': candidate_tip,
                'adopted_tip': adopted_tip,
                'acceptance_sha256': hashlib.sha256(receipt_raw).hexdigest(),
                'original_adoption_sha256': hashlib.sha256(original_raw).hexdigest(),
                'original_readback_sha256': hashlib.sha256(envelope_raw).hexdigest(),
                'enrollment_digest': enrollment_digest
            })
            db.rollback()
            return {'original_acceptance': acceptance,
                    'original_adoption': original_adoption,
                    'original_readback_envelope': original_envelope,
                    'response_envelope': response,
                    'committed_acceptance_tip': candidate_tip}
    except (sqlite3.DatabaseError, KeyError, ValueError, TypeError) as exc:
        raise Hold('original committed keeper acceptance unavailable') from exc


def verify_acceptance_source(query, recovered_adoption, adopter_public,
                             verifier_public, enrollment_digest,
                             previous_adoption_tip):
    """Validate the signer, original readback and enrolled predecessor."""
    from readback597 import PROTO as READBACK_PROTO, verify_recovered_adoption
    try:
        body = query['body']
        if (body.get('protocol') != READBACK_PROTO
            or body.get('operation') != 'recover_adoption'
            or body.get('enrollment_digest') != enrollment_digest
            or body.get('expected_predecessor_adoption_tip') != previous_adoption_tip
            or not verify(verifier_public, body, query['signature'])):
            raise Hold('untrusted original acceptance request')
        return verify_recovered_adoption(
            query, recovered_adoption, adopter_public, previous_adoption_tip,
            enrollment_digest)
    except (KeyError, TypeError, ValueError) as exc:
        raise Hold('malformed acceptance source') from exc


def verify_original_readback(fresh_query, original_query, recovered_adoption, result,
                             keeper_public, adopter_public, enrollment_digest,
                             retained_previous_acceptance_tip,
                             retained_previous_adoption_tip):
    """Check exact originals and freshly signed envelope; independently retain tip."""
    try:
        receipt = result['original_acceptance']
        response = result['response_envelope']
        body = response['body']
        accepted_tip = verify_acceptance(
            receipt, keeper_public, adopter_public, original_query,
            recovered_adoption, retained_previous_acceptance_tip,
            retained_previous_adoption_tip, enrollment_digest)
        raw_receipt = canonical(receipt)
        raw_adoption = canonical(recovered_adoption['original_adoption'])
        raw_readback = canonical(recovered_adoption['probe_response'])
        if (body.get('protocol') != PROTO
            or body.get('operation') != 'original_acceptance_result'
            or body.get('nonce') != fresh_query['body']['nonce']
            or body.get('query_hash') != digest(fresh_query)
            or body.get('original_query_hash') != digest(original_query)
            or body.get('previous_acceptance_tip') != retained_previous_acceptance_tip
            or body.get('committed_acceptance_tip') != accepted_tip
            or body.get('adopted_tip') != digest(recovered_adoption['original_adoption'])
            or body.get('acceptance_sha256') != hashlib.sha256(raw_receipt).hexdigest()
            or body.get('original_adoption_sha256') != hashlib.sha256(raw_adoption).hexdigest()
            or body.get('original_readback_sha256') != hashlib.sha256(raw_readback).hexdigest()
            or body.get('enrollment_digest') != enrollment_digest
            or result['original_adoption'] != recovered_adoption['original_adoption']
            or result['original_readback_envelope'] != recovered_adoption['probe_response']
            or result.get('committed_acceptance_tip') != accepted_tip
            or not verify(keeper_public, body, response['signature'])):
            raise Hold('untrusted recovered keeper certificate')
        return accepted_tip
    except (KeyError, TypeError, ValueError) as exc:
        raise Hold('malformed recovered keeper acceptance') from exc
