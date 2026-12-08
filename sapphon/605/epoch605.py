"""SAPPHON-605 — multi-epoch original-source and dual-witness succession.

Reference qualification: no externally administered independent custodians.
Exactly authenticated signed source and both witness lineages are retained
as original canonical bytes in an append-only SQLite journal. All three
predecessor tips are supplied by caller and checked against retained history.
"""
import json
import sqlite3
from contextlib import closing
from pathlib import Path

from admission603 import (
    Hold, ZERO, PROTO as P603, P598, P601, P602,
    canon, sha, valid, pub, sign, check
)

PROTO = "SAPPHON-605-persistent-challenge-v1"
PW600 = "SAPPHON-600-dual-witness-v1"


def verify_epoch(bundle, trust, ordinal, predecessor):
    """Validate exact original signatures and an explicit 3-chain predecessor."""
    if not isinstance(bundle, dict) or not isinstance(predecessor, dict):
        raise Hold("missing epoch or trusted predecessor")
    if ordinal < 1 or not isinstance(ordinal, int):
        raise Hold("invalid epoch")
    for field in ("keeper", "verifier", "enrollment", "a", "b"):
        if not valid(trust.get(field)):
            raise Hold("missing enrolled signing root")
    if (trust["a"] == trust["b"] or not trust.get("identity_a")
        or not trust.get("identity_b")
        or trust["identity_a"] == trust["identity_b"]):
        raise Hold("witnesses not separately enrolled")
    for field in ("source", "a", "b"):
        if not valid(predecessor.get(field)):
            raise Hold("missing historical predecessor pin")
    source = bundle.get("source")
    s = check(source, trust["keeper"])
    if (s.get("protocol") != P598 or s.get("operation") != "accept"
        or type(s.get("ordinal")) is not int or s["ordinal"] != ordinal
        or s.get("previous_acceptance_tip") != predecessor["source"]
        or s.get("enrollment_digest") != trust["enrollment"]):
        raise Hold("source ordinal / signed ancestry mismatch")
    source_tip = sha(source)
    if bundle.get("source_tip") != source_tip:
        raise Hold("source digest differs")
    outputs = {}
    for side in ("a", "b"):
        item = bundle.get(side)
        if not isinstance(item, dict):
            raise Hold("missing witness bundle")
        pk = trust[side]
        identity = trust["identity_" + side]
        try:
            wc = check(item["witness_certificate"], pk)
            q = check(item["original_query"], trust["verifier"])
            response = check(item["original_response"], pk)
            rp = check(item["recovery_probe"], trust["verifier"])
            envelope = check(item["recovery_envelope"], pk)
            prior_transcript = item["previous_transcript_tip"]
            witness_tip = sha(item["witness_certificate"])
            transcript_tip = sha(item["original_response"])
            if (prior_transcript != predecessor["transcript_"+side] or not valid(prior_transcript) or not valid(q.get("nonce"))
                or not valid(rp.get("nonce")) or q["nonce"] == rp["nonce"]):
                raise Hold("invalid original challenge nonce")
            if wc != dict(protocol=PW600, identity=identity, ordinal=ordinal,
                          previous_witness_tip=predecessor[side],
                          source_tip=source_tip,
                          source_previous_tip=predecessor["source"],
                          source_ordinal=ordinal,
                          enrollment_digest=trust["enrollment"],
                          keeper_public=trust["keeper"], witness_public=pk,
                          original_sha256=sha(canon(source))):
                raise Hold("original witness ancestry substituted")
            if q != dict(protocol=P601, operation="readback", identity=identity,
                         nonce=q["nonce"], expected_witness_tip=witness_tip,
                         expected_transcript_tip=prior_transcript,
                         enrollment_digest=trust["enrollment"]):
                raise Hold("original signed challenge substituted")
            # One persistent response ordinal per source epoch.
            if response != dict(
                    protocol=P601, operation="readback_result", identity=identity,
                    ordinal=ordinal, nonce=q["nonce"], query_hash=sha(item["original_query"]),
                    original_sha256=sha(canon(source)),
                    original_tip=source_tip, witness_tip=witness_tip,
                    previous_transcript_tip=prior_transcript,
                    enrollment_digest=trust["enrollment"]):
                raise Hold("original signed response altered")
            if rp != dict(
                    protocol=P602, operation="recover", identity=identity,
                    nonce=rp["nonce"], original_request_hash=sha(item["original_query"]),
                    expected_witness_tip=witness_tip,
                    expected_predecessor_transcript_tip=prior_transcript,
                    enrollment_digest=trust["enrollment"]):
                raise Hold("recovery challenge substituted")
            if envelope != dict(
                    protocol=P602, operation="recover_result", identity=identity,
                    probe_nonce=rp["nonce"], probe_hash=sha(item["recovery_probe"]),
                    original_query_hash=sha(item["original_query"]),
                    original_nonce=q["nonce"], witness_tip=witness_tip,
                    previous_transcript_tip=prior_transcript,
                    committed_transcript_tip=transcript_tip,
                    exact_response_sha256=sha(canon(item["original_response"])),
                    exact_source_sha256=sha(canon(source)), source_tip=source_tip,
                    enrollment_digest=trust["enrollment"]):
                raise Hold("recovery envelope changed")
        except (KeyError, TypeError, ValueError) as exc:
            raise Hold("missing or malformed signed witness chain") from exc
        outputs[side] = {
            "witness_tip": witness_tip, "response_tip": transcript_tip,
            "predecessor_transcript": prior_transcript}
    return {"source_tip":source_tip, **outputs}


class EpochJournal605:
    """Append-only signed epoch receipts. Caller must retain external highwater."""
    def __init__(self, path, key, trust, expected_tip=ZERO):
        if not valid(expected_tip):
            raise Hold("missing retained admission highwater")
        self.path = Path(path)
        self.key = key
        self.pk = pub(key)
        self.trust = dict(trust)
        self.expected_tip = expected_tip
        with closing(sqlite3.connect(self.path, timeout=5)) as db:
            db.execute("PRAGMA synchronous=FULL")
            db.execute("""CREATE TABLE IF NOT EXISTS epochs605 (
                ordinal INTEGER PRIMARY KEY,
                previous TEXT NOT NULL,
                tip TEXT UNIQUE NOT NULL,
                evidence BLOB NOT NULL,
                receipt BLOB NOT NULL)""")
            db.commit()
        self.audit()

    def _audit(self, db, pinned):
        rows=db.execute(
            "SELECT ordinal,previous,tip,evidence,receipt FROM epochs605 ORDER BY ordinal"
        ).fetchall()
        prior_receipt=ZERO
        predecessor={"source":ZERO, "a":ZERO, "b":ZERO, "transcript_a":ZERO, "transcript_b":ZERO}
        seen=set()
        for n,(ordinal,previous,tip,raw_bundle,raw_receipt) in enumerate(rows,1):
            try:
                bundle=json.loads(raw_bundle)
                cert=json.loads(raw_receipt)
                info=verify_epoch(bundle,self.trust,n,predecessor)
                for side in ("a","b"):
                    nonce=bundle[side]["original_query"]["body"]["nonce"]
                    if nonce in seen: raise Hold("historical nonce replay")
                    seen.add(nonce)
                body=check(cert,self.pk)
                expected=dict(
                    protocol=PROTO, ordinal=n,
                    previous_admission_tip=prior_receipt,
                    previous_source_tip=predecessor["source"],
                    source_tip=info["source_tip"],
                    previous_witness_a_tip=predecessor["a"],
                    previous_witness_b_tip=predecessor["b"],
                    witness_a_tip=info["a"]["witness_tip"],
                    witness_b_tip=info["b"]["witness_tip"],
                    response_a_tip=info["a"]["response_tip"],
                    response_b_tip=info["b"]["response_tip"],
                    predecessor_transcript_a=info["a"]["predecessor_transcript"],
                    predecessor_transcript_b=info["b"]["predecessor_transcript"],
                    evidence_sha256=sha(raw_bundle),
                    enrollment_digest=self.trust["enrollment"])
                if (ordinal!=n or previous!=prior_receipt
                    or not valid(tip) or tip!=sha(cert)
                    or canon(bundle)!=raw_bundle or canon(cert)!=raw_receipt
                    or body!=expected):
                    raise Hold("historical signed epoch receipt changed")
                predecessor={"source":info["source_tip"],
                             "a":info["a"]["witness_tip"],
                             "b":info["b"]["witness_tip"], "transcript_a":info["a"]["response_tip"], "transcript_b":info["b"]["response_tip"]}
                prior_receipt=tip
            except (KeyError, TypeError, ValueError) as exc:
                raise Hold("malformed signed historical epoch") from exc
        if prior_receipt!=pinned:
            raise Hold("external epoch highwater mismatch")
        return {"count":len(rows), "tip":prior_receipt, "predecessor":predecessor,"seen":seen}

    def audit(self):
        with closing(sqlite3.connect(self.path, timeout=5)) as db:
            return self._audit(db,self.expected_tip)

    def admit(self,bundle,expected_previous_tip):
        if expected_previous_tip!=self.expected_tip:
            raise Hold("stale external admission predecessor")
        with closing(sqlite3.connect(self.path,timeout=5)) as db:
            db.execute("PRAGMA synchronous=FULL")
            db.execute("BEGIN IMMEDIATE")
            state=self._audit(db,self.expected_tip)
            info=verify_epoch(bundle,self.trust,state["count"]+1,state["predecessor"])
            seen=set(state["seen"])
            for side in ("a","b"):
                nonce=bundle[side]["original_query"]["body"]["nonce"]
                if nonce in seen: raise Hold("historical nonce replay")
                seen.add(nonce)
            prev=state["predecessor"]
            receipt=sign(self.key,dict(
                protocol=PROTO, ordinal=state["count"]+1,
                previous_admission_tip=state["tip"],
                previous_source_tip=prev["source"], source_tip=info["source_tip"],
                previous_witness_a_tip=prev["a"],
                previous_witness_b_tip=prev["b"],
                witness_a_tip=info["a"]["witness_tip"],
                witness_b_tip=info["b"]["witness_tip"],
                response_a_tip=info["a"]["response_tip"],
                response_b_tip=info["b"]["response_tip"],
                predecessor_transcript_a=info["a"]["predecessor_transcript"],
                predecessor_transcript_b=info["b"]["predecessor_transcript"],
                evidence_sha256=sha(canon(bundle)),
                enrollment_digest=self.trust["enrollment"]))
            tip=sha(receipt)
            db.execute("INSERT INTO epochs605 VALUES(?,?,?,?,?)",
                       (state["count"]+1,state["tip"],tip,canon(bundle),canon(receipt)))
            self.interrupt("before_commit")
            db.commit()
            self.expected_tip=tip
            return receipt

    def interrupt(self,stage):
        pass
