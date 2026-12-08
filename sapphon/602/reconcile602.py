"""SAPPHON-602 — exact original SAPPHON-601 response-loss readback.

A signed read-only probe retrieves the original committed witness challenge
response. The one-use 601 nonce remains consumed. No new transcript is
written; a freshly signed envelope does not replace the original response.
Retained predecessor tips must be supplied by a separate trusted custodian.
"""
import json
import sqlite3
from contextlib import closing
from pathlib import Path

from dual_witness600 import (Hold, ZERO, Witness600, canonical, checked, hex64,
                             pub, sha, sign, source_acceptance)
from original_readback601 import (ChallengeWitness601, PROTO as P601,
                                   verify_pair601)

PROTO = "SAPPHON-602-original-readback-reconciliation-v1"


def recover_committed602(path, original_query, recovery_probe, witness_key,
                         witness_public, verifier_public, keeper_public, identity,
                         enrollment_digest, retained_witness_tip,
                         retained_predecessor_transcript_tip):
    """Retrieve exactly one committed transcript successor under a trusted tip.

    Each SQLite operation is read-only and uses one snapshot. The original
    SAPPHON-601 request and the new recovery probe must both be signed by the
    enrolled verifier key. This function never signs the original response.
    """
    if not all(hex64(x) for x in (witness_public, verifier_public,
                 keeper_public, enrollment_digest, retained_witness_tip,
                 retained_predecessor_transcript_tip)):
        raise Hold("missing enrolled keys or external historical highwaters")
    if pub(witness_key) != witness_public:
        raise Hold("local signing key not enrolled as this witness")
    old = checked(original_query, verifier_public)
    probe = checked(recovery_probe, verifier_public)
    if (old.get("protocol") != P601 or old.get("operation") != "readback"
        or old.get("identity") != identity
        or not hex64(old.get("nonce"))
        or old.get("expected_witness_tip") != retained_witness_tip
        or old.get("expected_transcript_tip") != retained_predecessor_transcript_tip
        or old.get("enrollment_digest") != enrollment_digest
        or probe.get("protocol") != PROTO or probe.get("operation") != "recover"
        or probe.get("identity") != identity
        or not hex64(probe.get("nonce"))
        or probe["nonce"] == old["nonce"]
        or probe.get("original_request_hash") != sha(original_query)
        or probe.get("expected_witness_tip") != retained_witness_tip
        or probe.get("expected_predecessor_transcript_tip") != retained_predecessor_transcript_tip
        or probe.get("enrollment_digest") != enrollment_digest):
        raise Hold("unaligned signed original and recovery authorization")

    uri = Path(path).resolve().as_uri() + "?mode=ro"
    try:
        with closing(sqlite3.connect(uri, uri=True, timeout=5)) as db:
            db.execute("BEGIN")
            # The historical witness log is audited against the PREVIOUSLY
            # retained witness highwater; the latest candidate is never used
            # as a self-authenticating external witness tip.
            w = object.__new__(Witness600)
            w.identity = identity
            w.pk = witness_public
            w.keeper_public = keeper_public
            w.enrollment = enrollment_digest
            w.expected_tip = retained_witness_tip
            witness_state = Witness600._audit(w, db, retained_witness_tip)
            if not witness_state["count"]:
                raise Hold("witness has no original source")

            rows = db.execute("SELECT ordinal,nonce,previous,tip,request,response "
                              "FROM readback601 ORDER BY ordinal").fetchall()
            if retained_predecessor_transcript_tip == ZERO:
                base_count = 0
            else:
                matches = [i + 1 for i, row in enumerate(rows)
                           if row[3] == retained_predecessor_transcript_tip]
                if len(matches) != 1:
                    raise Hold("retained transcript predecessor absent or ambiguous")
                base_count = matches[0]
            if len(rows) != base_count + 1:
                raise Hold("not exactly one committed, unacknowledged readback")
            number, nonce, predecessor, successor, raw_request, raw_response = rows[-1]
            if (number != base_count + 1 or nonce != old["nonce"]
                or predecessor != retained_predecessor_transcript_tip
                or raw_request != canonical(original_query)):
                raise Hold("not the original consumed witness challenge")
            # Full transcript audit against observed provisional successor,
            # then compare predecessor against the EXTERNALLY held tip.
            verifier = object.__new__(ChallengeWitness601)
            verifier.witness = w
            verifier.verifier_public = verifier_public
            verifier.expected_transcript_tip = successor
            state = ChallengeWitness601._audit(verifier, db)
            if (state["challenge_count"] != base_count + 1
                or state["transcript_tip"] != successor
                or state["witness_tip"] != retained_witness_tip):
                raise Hold("original witness ancestry audit differs")
            response = json.loads(raw_response)
            rb = checked(response, witness_public)
            original_row = db.execute(
                "SELECT original FROM witness600 WHERE tip=?",
                (retained_witness_tip,)).fetchone()
            if original_row is None:
                raise Hold("original signed source bytes missing")
            original_bytes = original_row[0]
            original = json.loads(original_bytes)
            source_acceptance(original, keeper_public, enrollment_digest)
            if (canonical(original) != original_bytes
                or canonical(response) != raw_response
                or successor != sha(response)
                or rb.get("protocol") != P601
                or rb.get("operation") != "readback_result"
                or rb.get("identity") != identity
                or rb.get("nonce") != old["nonce"]
                or rb.get("query_hash") != sha(original_query)
                or rb.get("witness_tip") != retained_witness_tip
                or rb.get("original_tip") != sha(original)
                or rb.get("original_sha256") != sha(original_bytes)
                or rb.get("previous_transcript_tip") != retained_predecessor_transcript_tip):
                raise Hold("signed response or original source substituted")

            envelope = sign(witness_key, dict(
                protocol=PROTO, operation="recover_result", identity=identity,
                probe_nonce=probe["nonce"], probe_hash=sha(recovery_probe),
                original_query_hash=sha(original_query),
                original_nonce=old["nonce"], witness_tip=retained_witness_tip,
                previous_transcript_tip=retained_predecessor_transcript_tip,
                committed_transcript_tip=successor,
                exact_response_sha256=sha(raw_response),
                exact_source_sha256=sha(original_bytes),
                source_tip=sha(original), enrollment_digest=enrollment_digest))
            db.rollback()
            return dict(original=original, response=response,
                        transcript_tip=successor, recovery_envelope=envelope)
    except (sqlite3.DatabaseError, TypeError, KeyError, ValueError) as exc:
        raise Hold("original signed witness response unavailable") from exc


def verify_recovery602(original_query, recovery_probe, recovered,
                       witness_public, verifier_public, identity,
                       enrollment_digest, expected_witness_tip,
                       expected_predecessor_transcript_tip, expected_source_tip):
    """Verify recovered original response with strictly enrolled trust roots."""
    qb = checked(original_query, verifier_public)
    pb = checked(recovery_probe, verifier_public)
    envelope = recovered.get("recovery_envelope")
    if not isinstance(envelope, dict) or not isinstance(recovered.get("response"), dict):
        raise Hold("missing authenticated recovery envelope or response")
    eb = checked(envelope, witness_public)
    rb = checked(recovered["response"], witness_public)
    original = recovered.get("original")
    if not isinstance(original, dict):
        raise Hold("missing original source")
    if (pb.get("protocol") != PROTO or pb.get("operation") != "recover"
        or pb.get("identity") != identity or not hex64(pb.get("nonce"))
        or pb.get("nonce") == qb.get("nonce")
        or pb.get("original_request_hash") != sha(original_query)
        or pb.get("expected_witness_tip") != expected_witness_tip
        or pb.get("expected_predecessor_transcript_tip") != expected_predecessor_transcript_tip
        or pb.get("enrollment_digest") != enrollment_digest
        or qb.get("protocol") != P601 or qb.get("operation") != "readback"
        or qb.get("identity") != identity
        or qb.get("expected_witness_tip") != expected_witness_tip
        or qb.get("expected_transcript_tip") != expected_predecessor_transcript_tip
        or qb.get("enrollment_digest") != enrollment_digest
        or eb != dict(protocol=PROTO, operation="recover_result", identity=identity,
            probe_nonce=pb["nonce"], probe_hash=sha(recovery_probe),
            original_query_hash=sha(original_query), original_nonce=qb["nonce"],
            witness_tip=expected_witness_tip,
            previous_transcript_tip=expected_predecessor_transcript_tip,
            committed_transcript_tip=recovered.get("transcript_tip"),
            exact_response_sha256=sha(canonical(recovered["response"])),
            exact_source_sha256=sha(canonical(original)),
            source_tip=sha(original), enrollment_digest=enrollment_digest)
        or rb.get("protocol") != P601 or rb.get("operation") != "readback_result"
        or rb.get("nonce") != qb["nonce"] or rb.get("identity") != identity
        or rb.get("query_hash") != sha(original_query)
        or rb.get("witness_tip") != expected_witness_tip
        or rb.get("previous_transcript_tip") != expected_predecessor_transcript_tip
        or rb.get("original_tip") != expected_source_tip
        or rb.get("original_sha256") != sha(canonical(original))
        or sha(recovered["response"]) != recovered.get("transcript_tip")
        or sha(original) != expected_source_tip):
        raise Hold("recovered response fails external highwater parity")
    return recovered["transcript_tip"]


def verify_dual_recovery602(source, original_query_a, recovery_probe_a,
                            recovered_a, original_query_b, recovery_probe_b,
                            recovered_b, witness_cert_a, witness_cert_b,
                            keeper_public, enrollment_digest, source_tip,
                            witness_public_a, witness_public_b, verifier_public,
                            identity_a, identity_b, witness_tip_a, witness_tip_b,
                            transcript_predecessor_a, transcript_predecessor_b):
    """Authenticate both recovered histories, then reuse SAPPHON-601 parity."""
    tip_a = verify_recovery602(original_query_a, recovery_probe_a, recovered_a,
        witness_public_a, verifier_public, identity_a, enrollment_digest,
        witness_tip_a, transcript_predecessor_a, source_tip)
    tip_b = verify_recovery602(original_query_b, recovery_probe_b, recovered_b,
        witness_public_b, verifier_public, identity_b, enrollment_digest,
        witness_tip_b, transcript_predecessor_b, source_tip)
    parity = verify_pair601(source, original_query_a,
        {k:recovered_a[k] for k in ("original","response","transcript_tip")},
        original_query_b,
        {k:recovered_b[k] for k in ("original","response","transcript_tip")},
        witness_cert_a, witness_cert_b, keeper_public, enrollment_digest,
        source_tip, witness_public_a, witness_public_b, verifier_public,
        identity_a, identity_b, witness_tip_a, witness_tip_b,
        transcript_predecessor_a, transcript_predecessor_b)
    return {**parity, "recovered_transcript_tip_a":tip_a,
            "recovered_transcript_tip_b":tip_b,
            "external_retentions_qualified":False,
            "independent_custody_qualified":False}
