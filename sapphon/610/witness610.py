"""SAPPHON-610 — separately enrolled signed checkpoint readback.

Local reference authority only. The external verifier PIN must be supplied by
the caller, never inferred from a mutable source journal. Two distinct signing
keys are required. No independently administered process is demonstrated.
"""
import hashlib
import json
import sqlite3
from pathlib import Path
from contextlib import closing
from succession492 import ZERO, Hold, canonical, digest, certified, public, verify
from witness592 import _hex64
from retention609 import PROTO as P609

PROTO="SAPPHON-610-external-checkpoint-challenge-v1"

def _sha(raw):
    return hashlib.sha256(raw).hexdigest()

def check_checkpoint610(checkpoint,custody_public,source_acquisition_public,
                        enrollment,expected_prior_609,expected_607):
    try:
        body=checkpoint["body"]
        if (body.get("protocol")!=P609
            or body.get("previous_custody_tip")!=expected_prior_609
            or body.get("original_acquisition_tip")!=expected_607
            or body.get("custodian_public")!=custody_public
            or body.get("enrollment_digest")!=enrollment
            or not _hex64(body.get("previous_custody_tip"))
            or not _hex64(body.get("original_acquisition_tip"))
            or not verify(custody_public,body,checkpoint["signature"])):
            raise Hold("untrusted 609 checkpoint")
        return digest(checkpoint)
    except (KeyError,TypeError,ValueError) as exc:
        raise Hold("malformed 609 checkpoint") from exc

class CheckpointWitness610:
    """Signed local witness with durable challenge consumption and signed tips."""
    def __init__(self,path,witness_key,custody_public,acquisition_public,
                 verifier_public,enrollment,expected_tip=ZERO,batch_size=128):
        roots=(custody_public,acquisition_public,verifier_public,enrollment,expected_tip)
        if not all(_hex64(x) for x in roots):
            raise Hold("missing enrolled roots or external highwater")
        if type(batch_size) is not int or not 1<=batch_size<=4096:
            raise Hold("invalid history batch")
        self.pk=public(witness_key)
        if len({self.pk,custody_public,acquisition_public,verifier_public})!=4:
            raise Hold("self-issued custody cannot qualify as a distinct witness")
        self.key=witness_key;self.path=Path(path);self.expected_tip=expected_tip
        self.custody_public=custody_public
        self.acquisition_public=acquisition_public
        self.verifier_public=verifier_public
        self.enrollment=enrollment;self.batch_size=batch_size
        with closing(sqlite3.connect(self.path,timeout=5)) as db:
            db.execute("PRAGMA synchronous=FULL")
            db.execute("""CREATE TABLE IF NOT EXISTS witness610(
                ordinal INTEGER PRIMARY KEY, previous TEXT NOT NULL,
                tip TEXT NOT NULL UNIQUE, nonce TEXT NOT NULL UNIQUE,
                request BLOB NOT NULL,checkpoint BLOB NOT NULL,
                response BLOB NOT NULL)""")
            db.commit()
        self.audit()

    def _audit(self,db,pinned):
        cur=db.execute("""SELECT ordinal,previous,tip,nonce,request,
            checkpoint,response FROM witness610 ORDER BY ordinal""")
        prior=ZERO;prior_609=ZERO;prior_607=ZERO;count=0
        while True:
            batch=cur.fetchmany(self.batch_size)
            if not batch:break
            for ordinal,previous,tip,nonce,raw_q,raw_c,raw_r in batch:
                try:
                    query=json.loads(raw_q);checkpoint=json.loads(raw_c)
                    response=json.loads(raw_r)
                    q=query["body"];b=response["body"]
                    if (canonical(query)!=raw_q or canonical(checkpoint)!=raw_c
                        or canonical(response)!=raw_r
                        or not verify(self.verifier_public,q,query["signature"])
                        or q.get("protocol")!=PROTO or q.get("operation")!="checkpoint_readback"
                        or q.get("nonce")!=nonce or not _hex64(nonce)
                        or q.get("expected_witness_tip")!=prior
                        or q.get("expected_custody_predecessor")!=prior_609
                        or q.get("expected_original_acquisition_tip")!=checkpoint["body"].get("original_acquisition_tip")
                        or q.get("checkpoint_sha256")!=digest(checkpoint)
                        or q.get("enrollment_digest")!=self.enrollment
                        or check_checkpoint610(checkpoint,self.custody_public,
                            self.acquisition_public,self.enrollment,
                            prior_609,q["expected_original_acquisition_tip"])!=digest(checkpoint)):
                        raise Hold("untrusted historical witness challenge")
                    expected=dict(
                        protocol=PROTO,operation="checkpoint_readback_result",
                        ordinal=count+1,nonce=nonce,query_hash=digest(query),
                        previous_witness_tip=prior,
                        prior_custody_tip=prior_609,
                        custody_tip=digest(checkpoint),
                        original_acquisition_tip=q["expected_original_acquisition_tip"],
                        exact_checkpoint_sha256=_sha(raw_c),
                        enrollment_digest=self.enrollment,
                        witness_public=self.pk)
                    if (ordinal!=count+1 or previous!=prior or b!=expected
                        or not verify(self.pk,b,response["signature"])
                        or tip!=digest(response)):
                        raise Hold("signed witness history altered")
                    prior=tip;prior_609=digest(checkpoint)
                    prior_607=q["expected_original_acquisition_tip"]
                    count+=1
                except (KeyError,TypeError,ValueError) as exc:
                    raise Hold("malformed historical witness") from exc
        if prior!=pinned:
            raise Hold("external witness highwater mismatch")
        return dict(count=count,tip=prior,custody_tip=prior_609,
                    original_tip=prior_607)

    def audit(self):
        with closing(sqlite3.connect(self.path,timeout=5)) as db:
            return self._audit(db,self.expected_tip)

    def readback(self,query,checkpoint,expected_previous_tip):
        if expected_previous_tip!=self.expected_tip:
            raise Hold("stale witness predecessor")
        try:
            q=query["body"];c=checkpoint["body"]
            if (q.get("protocol")!=PROTO or q.get("operation")!="checkpoint_readback"
                or not _hex64(q.get("nonce"))
                or q.get("enrollment_digest")!=self.enrollment
                or not verify(self.verifier_public,q,query["signature"])):
                raise Hold("untrusted signed readback challenge")
        except (TypeError,KeyError,ValueError) as exc:
            raise Hold("malformed challenge") from exc
        with closing(sqlite3.connect(self.path,timeout=5)) as db:
            db.execute("PRAGMA synchronous=FULL")
            db.execute("BEGIN IMMEDIATE")
            state=self._audit(db,self.expected_tip)
            if (q.get("expected_witness_tip")!=state["tip"]
                or q.get("expected_custody_predecessor")!=state["custody_tip"]
                or q.get("expected_original_acquisition_tip")!=c.get("original_acquisition_tip")
                or q.get("checkpoint_sha256")!=digest(checkpoint)):
                raise Hold("stale or substituted checkpoint challenge")
            check_checkpoint610(checkpoint,self.custody_public,
                                self.acquisition_public,self.enrollment,
                                state["custody_tip"],c["original_acquisition_tip"])
            raw_c=canonical(checkpoint)
            body=dict(protocol=PROTO,operation="checkpoint_readback_result",
                ordinal=state["count"]+1,nonce=q["nonce"],query_hash=digest(query),
                previous_witness_tip=state["tip"],
                prior_custody_tip=state["custody_tip"],
                custody_tip=digest(checkpoint),
                original_acquisition_tip=c["original_acquisition_tip"],
                exact_checkpoint_sha256=_sha(raw_c),
                enrollment_digest=self.enrollment,
                witness_public=self.pk)
            response=certified(self.key,body);tip=digest(response)
            try:
                db.execute("INSERT INTO witness610 VALUES(?,?,?,?,?,?,?)",
                    (state["count"]+1,state["tip"],tip,q["nonce"],
                     canonical(query),raw_c,canonical(response)))
            except sqlite3.IntegrityError as exc:
                raise Hold("replayed checkpoint challenge") from exc
            self.interrupt("before_commit")
            db.commit();self.expected_tip=tip
            return dict(response=response,checkpoint=checkpoint,witness_tip=tip)

    def interrupt(self,stage):
        pass


def verify_readback610(result,query,witness_public,verifier_public,
                       custody_public,acquisition_public,enrollment,
                       expected_previous_witness_tip,expected_previous_custody_tip,
                       expected_original_tip):
    """Verify documentary signed readback under enrolled external pins."""
    try:
        q=query["body"];r=result["response"];rb=r["body"]
        c=result["checkpoint"];cb=c["body"]
        if (len({witness_public,verifier_public,custody_public,acquisition_public})!=4
            or not verify(verifier_public,q,query["signature"])
            or not verify(witness_public,rb,r["signature"])
            or q.get("protocol")!=PROTO or q.get("operation")!="checkpoint_readback"
            or not _hex64(q.get("nonce"))
            or q.get("expected_witness_tip")!=expected_previous_witness_tip
            or q.get("expected_custody_predecessor")!=expected_previous_custody_tip
            or q.get("expected_original_acquisition_tip")!=expected_original_tip
            or q.get("checkpoint_sha256")!=digest(c)
            or q.get("enrollment_digest")!=enrollment
            or check_checkpoint610(c,custody_public,acquisition_public,enrollment,
                expected_previous_custody_tip,expected_original_tip)!=digest(c)
            or rb!=dict(protocol=PROTO,operation="checkpoint_readback_result",
                ordinal=rb["ordinal"],nonce=q["nonce"],query_hash=digest(query),
                previous_witness_tip=expected_previous_witness_tip,
                prior_custody_tip=expected_previous_custody_tip,
                custody_tip=digest(c),
                original_acquisition_tip=expected_original_tip,
                exact_checkpoint_sha256=_sha(canonical(c)),
                enrollment_digest=enrollment,witness_public=witness_public)
            or not isinstance(rb.get("ordinal"),int) or rb["ordinal"]<1
            or result.get("witness_tip")!=digest(r)):
            raise Hold("signed checkpoint challenge readback failed")
        return result["witness_tip"]
    except (KeyError,TypeError,ValueError) as exc:
        raise Hold("malformed checkpoint witness response") from exc
