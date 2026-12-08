"""SAPPHON-601 — Original SAPPHON-598 source readback and signed witness challenges.

Only the original keeper database is opened read-only; witness challenge
consumption is a LOCAL SQLite transaction. This is a transport-neutral adapter
for future remote witnesses, not a deployed remote authenticated service.
Separately administered keys/storage and external highwater are NOT proven.
"""
import hashlib
import json
import sqlite3
from contextlib import closing
from pathlib import Path

from succession492 import Hold as OriginHold, canonical as origin_canonical, digest as origin_digest
from accept598 import ExternalAcceptance598
from dual_witness600 import (Witness600, Hold, ZERO, PROTO as W600,
                             canonical, sha, sign, checked, pub, hex64,
                             verify_dual, source_acceptance)

PROTO = "SAPPHON-601-original-source-challenge-v1"


def original598_readback(path, acceptance_tip, keeper_public, adopter_public,
                         verifier_public, enrollment_digest):
    """Read and audit actual acceptance598 rows without synthesizing certificates.

    Accepts an externally retained original keeper highwater. Never learn
    the trusted tip from the same mutable store being audited.
    """
    if not all(hex64(v) for v in (acceptance_tip, keeper_public,
                                  adopter_public, verifier_public,
                                  enrollment_digest)):
        raise Hold("missing original source enrollment or external highwater")
    uri = Path(path).resolve().as_uri() + "?mode=ro"
    try:
        with closing(sqlite3.connect(uri, uri=True, timeout=5)) as db:
            db.execute("BEGIN")
            checker = object.__new__(ExternalAcceptance598)
            checker.pk = keeper_public
            checker.adopter_public = adopter_public
            checker.verifier_public = verifier_public
            checker.enrollment_digest = enrollment_digest
            checker.expected_tip = acceptance_tip
            state = ExternalAcceptance598._audit(checker, db)
            row = db.execute(
                "SELECT receipt FROM accepted598 ORDER BY ordinal DESC LIMIT 1").fetchone()
            if row is None:
                raise Hold("no original accepted keeper certificate")
            original_raw = row[0]
            original = json.loads(original_raw)
            if (origin_canonical(original) != original_raw
                or canonical(original) != original_raw
                or origin_digest(original) != acceptance_tip
                or sha(original) != acceptance_tip
                or state["acceptance_tip"] != acceptance_tip):
                raise Hold("cross-protocol original byte identity mismatch")
            source_acceptance(original, keeper_public, enrollment_digest)
            db.rollback()
            return {"original": original, "exact_sha256": hashlib.sha256(original_raw).hexdigest(),
                    "original_tip": acceptance_tip, "ordinal": state["count"]}
    except (sqlite3.Error, ValueError, TypeError, KeyError, OriginHold) as exc:
        raise Hold("original 598 source readback/audit failed") from exc


class ChallengeWitness601:
    """One-use readback challenges against precommitted Witness600 evidence.

    A witness journal and transcript journal share the same local SQLite file.
    A caller MUST preserve expected witness tip and expected transcript tip
    outside that file and refuse a claimed rollback or unacknowledged successor.
    """
    def __init__(self, witness600, verifier_public, expected_transcript_tip=ZERO):
        if not isinstance(witness600, Witness600) or not all(hex64(x) for x in (
            verifier_public, expected_transcript_tip)):
            raise Hold("missing authentic witness or transcript enrollment")
        self.witness = witness600
        self.verifier_public = verifier_public
        self.expected_transcript_tip = expected_transcript_tip
        with closing(sqlite3.connect(self.witness.path, timeout=5)) as db:
            db.execute("PRAGMA synchronous=FULL")
            db.execute("""CREATE TABLE IF NOT EXISTS readback601 (
                ordinal INTEGER PRIMARY KEY,
                nonce TEXT NOT NULL UNIQUE,
                previous TEXT NOT NULL,
                tip TEXT NOT NULL UNIQUE,
                request BLOB NOT NULL,
                response BLOB NOT NULL)""")
            db.commit()
        self.audit()

    def _audit(self, db):
        state = self.witness._audit(db, self.witness.expected_tip)
        rows = db.execute("SELECT ordinal,nonce,previous,tip,request,response "
                          "FROM readback601 ORDER BY ordinal").fetchall()
        prior = ZERO
        known = db.execute("SELECT tip,original FROM witness600 ORDER BY ordinal").fetchall()
        tips = {tip: original for tip, original in known}
        for ordinal, (number, nonce, predecessor, tip, raw_request, raw_response) in enumerate(rows, 1):
            try:
                request, response = json.loads(raw_request), json.loads(raw_response)
                qb = checked(request, self.verifier_public)
                rb = checked(response, self.witness.pk)
                if (number != ordinal or nonce != qb.get("nonce")
                    or predecessor != prior or not hex64(nonce)
                    or canonical(request) != raw_request or canonical(response) != raw_response
                    or tip != sha(response)
                    or qb.get("protocol") != PROTO or qb.get("operation") != "readback"
                    or qb.get("identity") != self.witness.identity
                    or qb.get("expected_witness_tip") not in tips
                    or qb.get("enrollment_digest") != self.witness.enrollment
                    or qb.get("expected_transcript_tip") != predecessor
                    or rb != dict(protocol=PROTO, operation="readback_result",
                        identity=self.witness.identity, ordinal=ordinal,
                        nonce=nonce, query_hash=sha(request),
                        original_sha256=sha(tips[qb["expected_witness_tip"]]),
                        original_tip=sha(json.loads(tips[qb["expected_witness_tip"]])),
                        witness_tip=qb["expected_witness_tip"],
                        previous_transcript_tip=prior,
                        enrollment_digest=self.witness.enrollment)):
                    raise Hold("altered signed witness readback transcript")
                prior = tip
            except (ValueError, TypeError, KeyError) as exc:
                raise Hold("malformed witness transcript") from exc
        if prior != self.expected_transcript_tip:
            raise Hold("external challenge transcript highwater mismatch")
        return {**state, "challenge_count":len(rows), "transcript_tip":prior}

    def audit(self):
        with closing(sqlite3.connect(self.witness.path, timeout=5)) as db:
            return self._audit(db)

    def readback(self, query):
        qb = checked(query, self.verifier_public)
        if (qb.get("protocol") != PROTO or qb.get("operation") != "readback"
            or qb.get("identity") != self.witness.identity
            or not hex64(qb.get("nonce"))
            or qb.get("expected_witness_tip") != self.witness.expected_tip
            or qb.get("expected_transcript_tip") != self.expected_transcript_tip
            or qb.get("enrollment_digest") != self.witness.enrollment):
            raise Hold("incorrect signed witness challenge")
        with closing(sqlite3.connect(self.witness.path, timeout=5)) as db:
            db.execute("PRAGMA synchronous=FULL")
            db.execute("BEGIN IMMEDIATE")
            state = self._audit(db)
            if not state["count"]:
                raise Hold("no enrolled original witness")
            if db.execute("SELECT 1 FROM readback601 WHERE nonce=?", (qb["nonce"],)).fetchone():
                raise Hold("consumed witness challenge replay")
            original_row = db.execute(
                "SELECT original FROM witness600 WHERE tip=?", (self.witness.expected_tip,)).fetchone()
            if original_row is None:
                raise Hold("original witness bytes unavailable")
            original = json.loads(original_row[0])
            response = sign(self.witness.key, dict(
                protocol=PROTO, operation="readback_result",
                identity=self.witness.identity, ordinal=state["challenge_count"] + 1,
                nonce=qb["nonce"], query_hash=sha(query),
                original_sha256=sha(original_row[0]),
                original_tip=sha(original), witness_tip=self.witness.expected_tip,
                previous_transcript_tip=state["transcript_tip"],
                enrollment_digest=self.witness.enrollment))
            tip = sha(response)
            db.execute("INSERT INTO readback601 VALUES(?,?,?,?,?,?)",
                (state["challenge_count"] + 1, qb["nonce"],
                 state["transcript_tip"], tip, canonical(query), canonical(response)))
            self.interrupt("before_commit")
            db.commit()
            self.expected_transcript_tip = tip
            return {"response":response, "original":original, "transcript_tip":tip}

    def interrupt(self, stage):
        return None


def verify_pair601(source, query_a, result_a, query_b, result_b,
                   witness_cert_a, witness_cert_b,
                   keeper_public, enrollment, source_tip,
                   witness_public_a, witness_public_b, verifier_public,
                   identity_a, identity_b, external_tip_a, external_tip_b,
                   expected_prior_transcript_a, expected_prior_transcript_b):
    """Require original 598 source parity plus BOTH one-use signed responses."""
    if source["original_tip"] != source_tip or source["exact_sha256"] != sha(canonical(source["original"])):
        raise Hold("original source byte identity changed")
    parity = verify_dual(source["original"], witness_cert_a, witness_cert_b,
        keeper_public, enrollment, external_tip_a, external_tip_b,
        identity_a, identity_b, source_tip, witness_public_a, witness_public_b)
    for query, result, identity, enrolled_key, witness_tip, prior in (
        (query_a, result_a, identity_a, witness_public_a, external_tip_a, expected_prior_transcript_a),
        (query_b, result_b, identity_b, witness_public_b, external_tip_b, expected_prior_transcript_b)):
        if (not isinstance(result, dict) or not isinstance(query, dict)
            or not isinstance(result.get("response"), dict)
            or not isinstance(result.get("original"), dict)):
            raise Hold("missing signed witness challenge response")
        rb = checked(result["response"], enrolled_key)
        qb = checked(query, verifier_public)
        if (qb.get("protocol") != PROTO or qb.get("operation") != "readback"
            or qb.get("identity") != identity
            or qb.get("expected_witness_tip") != witness_tip
            or qb.get("expected_transcript_tip") != prior
            or rb.get("identity") != identity
            or rb.get("nonce") != qb.get("nonce")
            or rb.get("query_hash") != sha(query)
            or rb.get("original_tip") != source_tip
            or rb.get("original_sha256") != source["exact_sha256"]
            or rb.get("witness_tip") != witness_tip
            or rb.get("previous_transcript_tip") != prior
            or result.get("original") != source["original"]
            or sha(result["response"]) != result.get("transcript_tip")):
            raise Hold("dual authenticated challenge/readback parity failed")
    return {**parity, "challenge_parity":True, "independent_custody_qualified":False}
