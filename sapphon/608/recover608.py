"""SAPPHON-608 — read-only, exact SAPPHON-607 acknowledgment-loss recovery.

One already-committed 607 acquisition may follow an independently retained
predecessor. A fresh verifier-signed recovery probe requests its EXACT bytes.
No new acquisition, nonce consumption, or modification of the 607 DB occurs.
A signed response envelope authenticates this readback, but is not persisted.
Independently administered historical custody remains HOLD.
"""
import hashlib
import json
import sqlite3
from contextlib import closing
from pathlib import Path

from succession492 import ZERO, Hold, canonical, digest, certified, public, verify
from witness592 import _hex64
from acquisition607 import OriginalKeeperAcquisition607, PROTO as P607

PROTO = "SAPPHON-608-exact-original-acquisition-recovery-v1"


def _valid_original_query(query, verifier_public, enrollment):
    try:
        body=query["body"]
        if (not isinstance(body,dict) or body.get("protocol") != P607
            or body.get("operation") != "acquire"
            or not _hex64(body.get("nonce"))
            or body.get("enrollment_digest") != enrollment
            or not all(_hex64(body.get(k)) for k in
                       ("previous_acquisition_tip","source_598_tip",
                        "source_605_tip","source_606_tip"))
            or not verify(verifier_public,body,query["signature"])):
            raise Hold("original signed acquisition query invalid")
        return body
    except (KeyError,TypeError,ValueError) as exc:
        raise Hold("malformed original acquisition query") from exc


def _valid_probe(probe, verifier_public, original_query, prior_tip,
                 enrollment, acquisition_public):
    try:
        b=probe["body"]
        if (not isinstance(b,dict)
            or b.get("protocol") != PROTO or b.get("operation") != "recover"
            or not _hex64(b.get("nonce"))
            or b["nonce"] == original_query["body"]["nonce"]
            or b.get("original_query_hash") != digest(original_query)
            or b.get("expected_predecessor_acquisition_tip") != prior_tip
            or b.get("enrollment_digest") != enrollment
            or b.get("acquisition_public") != acquisition_public
            or not verify(verifier_public,b,probe["signature"])):
            raise Hold("unauthenticated response-loss probe")
        return b
    except (KeyError,TypeError,ValueError) as exc:
        raise Hold("malformed signed response-loss probe") from exc


def recover_original608(db_path, original_query, recovery_probe,
                        acquisition_key, verifier_public, enrollment,
                        retained_predecessor_tip, batch_size=128):
    """Recover exactly one source-owned signed 607 successor, no new rows.

    The retained predecessor tip must come from independent caller evidence.
    We verify full original 607 ancestry against the observed candidate tip,
    but never treat that observed candidate as external historical finality.
    """
    acquirer_public=public(acquisition_key)
    if (not all(_hex64(x) for x in (verifier_public,enrollment,
                                    retained_predecessor_tip))
        or type(batch_size) is not int or not 1<=batch_size<=4096):
        raise Hold("missing enrollment, independent predecessor or bounded limit")
    q=_valid_original_query(original_query,verifier_public,enrollment)
    p=_valid_probe(recovery_probe,verifier_public,original_query,
                   retained_predecessor_tip,enrollment,acquirer_public)
    if q["previous_acquisition_tip"] != retained_predecessor_tip:
        raise Hold("original query predecessor differs from independently retained pin")
    uri=Path(db_path).resolve().as_uri()+"?mode=ro"
    try:
        with closing(sqlite3.connect(uri,uri=True,timeout=5)) as db:
            db.execute("BEGIN")
            candidates=db.execute("""SELECT ordinal,previous,tip,nonce,query_hash,
              source_tip,source_605_tip,source_606_tip,exact_source,
              exact_605_receipt,exact_606_receipt,receipt
              FROM acquisition607 ORDER BY ordinal""")
            # The original journal is read in bounded batches. Every entry
            # must be audited before the candidate successor is accepted.
            rows=[]
            last_tip=ZERO
            count=0
            expected_ordinal=None
            matched=None
            while True:
                batch=candidates.fetchmany(batch_size)
                if not batch: break
                for row in batch:
                    ordinal,previous,tip,nonce,query_hash,*rest=row
                    if ordinal!=count+1 or previous!=last_tip:
                        raise Hold("original acquisition ancestry broken")
                    if last_tip==retained_predecessor_tip:
                        if matched is not None:
                            raise Hold("more than one successor after retained predecessor")
                        matched=row
                        expected_ordinal=ordinal
                    if matched is not None and ordinal>expected_ordinal:
                        raise Hold("acquisition advanced beyond pending predecessor")
                    count+=1
                    last_tip=tip
            if matched is None:
                raise Hold("no committed successor after retained predecessor")
            (ordinal,previous,tip,nonce,query_hash,tip598,tip605,tip606,
             raw598,raw605,raw606,raw_receipt)=matched
            if (previous!=retained_predecessor_tip
                or nonce!=q["nonce"] or query_hash!=digest(original_query)
                or tip598!=q["source_598_tip"] or tip605!=q["source_605_tip"]
                or tip606!=q["source_606_tip"]):
                raise Hold("committed successor is not the original consumed challenge")
            auditor=object.__new__(OriginalKeeperAcquisition607)
            auditor.key=acquisition_key
            auditor.pk=acquirer_public
            auditor.enrollment=enrollment
            auditor.batch_size=batch_size
            state=OriginalKeeperAcquisition607._audit(auditor,db,tip)
            if state["count"]!=ordinal or state["tip"]!=tip:
                raise Hold("original 607 audit is not the expected successor")
            original=json.loads(raw598)
            signed605=json.loads(raw605)
            signed606=json.loads(raw606)
            receipt=json.loads(raw_receipt)
            if (canonical(original)!=raw598
                or canonical(signed605)!=raw605
                or canonical(signed606)!=raw606
                or canonical(receipt)!=raw_receipt
                or digest(receipt)!=tip):
                raise Hold("original 607 bytes changed")
            response_body=dict(
                protocol=PROTO,operation="recover_result",
                probe_nonce=p["nonce"],probe_hash=digest(recovery_probe),
                original_query_hash=digest(original_query),
                original_nonce=q["nonce"],
                predecessor_acquisition_tip=retained_predecessor_tip,
                committed_acquisition_tip=tip,
                source_598_tip=tip598,source_605_tip=tip605,source_606_tip=tip606,
                exact_receipt_sha256=hashlib.sha256(raw_receipt).hexdigest(),
                exact_source_sha256=hashlib.sha256(raw598).hexdigest(),
                exact_605_sha256=hashlib.sha256(raw605).hexdigest(),
                exact_606_sha256=hashlib.sha256(raw606).hexdigest(),
                enrollment_digest=enrollment,acquisition_public=acquirer_public)
            envelope=certified(acquisition_key,response_body)
            db.rollback()
            return {"original_source":original,"source_605_receipt":signed605,
                    "source_606_receipt":signed606,"acquisition_receipt":receipt,
                    "acquisition_tip":tip,"recovery_envelope":envelope}
    except (sqlite3.Error,KeyError,ValueError,TypeError) as exc:
        raise Hold("original acquisition journal unavailable or malformed") from exc


def verify_recovery608(result, original_query, recovery_probe,
                       acquisition_public,verifier_public,enrollment,
                       retained_predecessor_tip,expected_598_tip,
                       expected_605_tip,expected_606_tip):
    """Verify original 607 bytes and a freshly signed readback envelope."""
    q=_valid_original_query(original_query,verifier_public,enrollment)
    p=_valid_probe(recovery_probe,verifier_public,original_query,
                   retained_predecessor_tip,enrollment,acquisition_public)
    try:
        receipt=result["acquisition_receipt"]
        b=receipt["body"]
        envelope=result["recovery_envelope"]
        eb=envelope["body"]
        original=result["original_source"]
        s605=result["source_605_receipt"]
        s606=result["source_606_receipt"]
        tip=digest(receipt)
        expected=dict(
            protocol=PROTO,operation="recover_result",
            probe_nonce=p["nonce"],probe_hash=digest(recovery_probe),
            original_query_hash=digest(original_query),original_nonce=q["nonce"],
            predecessor_acquisition_tip=retained_predecessor_tip,
            committed_acquisition_tip=tip,
            source_598_tip=expected_598_tip,
            source_605_tip=expected_605_tip,
            source_606_tip=expected_606_tip,
            exact_receipt_sha256=hashlib.sha256(canonical(receipt)).hexdigest(),
            exact_source_sha256=hashlib.sha256(canonical(original)).hexdigest(),
            exact_605_sha256=hashlib.sha256(canonical(s605)).hexdigest(),
            exact_606_sha256=hashlib.sha256(canonical(s606)).hexdigest(),
            enrollment_digest=enrollment,acquisition_public=acquisition_public)
        if (q["previous_acquisition_tip"]!=retained_predecessor_tip
            or q["source_598_tip"]!=expected_598_tip
            or q["source_605_tip"]!=expected_605_tip
            or q["source_606_tip"]!=expected_606_tip
            or b.get("protocol")!=P607
            or b.get("previous_acquisition_tip")!=retained_predecessor_tip
            or b.get("nonce")!=q["nonce"]
            or b.get("query_hash")!=digest(original_query)
            or b.get("source_tip")!=expected_598_tip
            or b.get("source_605_tip")!=expected_605_tip
            or b.get("source_606_tip")!=expected_606_tip
            or b.get("enrollment_digest")!=enrollment
            or b.get("acquisition_public")!=acquisition_public
            or digest(original)!=expected_598_tip
            or digest(s605)!=expected_605_tip
            or digest(s606)!=expected_606_tip
            or tip!=result.get("acquisition_tip")
            or not verify(acquisition_public,b,receipt["signature"])
            or eb!=expected
            or not verify(acquisition_public,eb,envelope["signature"])):
            raise Hold("signed original recovery violates external historical pins")
        return tip
    except (KeyError,ValueError,TypeError) as exc:
        raise Hold("missing authenticated original recovery evidence") from exc
