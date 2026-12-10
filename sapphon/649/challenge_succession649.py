"""SAPPHON-649: append-only signed custody challenge succession.

CI model only: signed records, SQLite WAL+FULL, per-row exact-byte readback,
one-use nonces and historical chain audit. Caller-supplied independently
retained highwater is mandatory for final admission but NOT available in CI.
Do not conflate SQLite durability with crash-safe fsync of host storage.
"""
import base64
import json
import re
import sqlite3
from pathlib import Path
from dual_highwater614 import H,Hold,raw,pub_bytes
from checkpoint619 import GENESIS
from external_custodian646 import verify_evidence
from enrollment_freshness648 import NONCE,HASH

DOMAIN="SAPPHON-649-custodian-challenge-succession-v1"
FIELDS={"domain","sequence","nonce","identity","operator","endpoint",
        "checkpoint","evidence_digest","external_highwater",
        "previous_receipt","custodian_sha"}

def body649(identity,operator,endpoint,checkpoint,public,nonce,seq,
            evidence_digest,external_highwater,previous):
    if type(seq) is not int or seq<1 or not isinstance(nonce,str) or not NONCE.fullmatch(nonce):
        raise Hold("649 invalid challenge sequence or nonce")
    if not all(isinstance(v,str) and HASH.fullmatch(v)
               for v in (checkpoint,evidence_digest,external_highwater,previous)):
        raise Hold("649 invalid ancestry digest")
    return {"domain":DOMAIN,"sequence":seq,"nonce":nonce,
            "identity":identity,"operator":operator,"endpoint":endpoint,
            "checkpoint":checkpoint,"evidence_digest":evidence_digest,
            "external_highwater":external_highwater,
            "previous_receipt":previous,"custodian_sha":H(pub_bytes(public))}

def fixture_sign649(key,store,nonce,seq,previous,evidence):
    """Test fixture only: NEVER claim a remotely operated custodian."""
    b=body649(store.identity,store.operator,store.endpoint,store.checkpoint,
              key.public_key(),nonce,seq,H(raw(evidence)),store.tip,previous)
    return {"body":b,"signature":base64.b64encode(key.sign(raw(b))).decode()}

def verify649(record,public,expected):
    if not isinstance(record,dict) or set(record)!={"body","signature"}:
        raise Hold("649 signed response required")
    b=record["body"]
    if not isinstance(b,dict) or set(b)!=FIELDS or b!=expected:
        raise Hold("649 challenge ancestry or enrollment mismatch")
    try:
        sig=base64.b64decode(record["signature"],validate=True)
        if len(sig)!=64:raise ValueError("signature length")
        public.verify(sig,raw(b))
    except Exception as exc:
        raise Hold("649 challenge signature invalid") from exc
    return H(raw(record))

class Succession649:
    def __init__(self,path,enrollment648):
        self.path=Path(path)
        self.parent=enrollment648
        if self.path.is_symlink() or self.path.resolve()==enrollment648.path.resolve():
            raise Hold("649 journal cannot overlap enrollment")
        self.identity=enrollment648.identity
        self.operator=enrollment648.operator
        self.endpoint=enrollment648.endpoint
        self.public=enrollment648.public
        self.checkpoint=enrollment648.checkpoint
        self.tip=enrollment648.tip
        self.db=sqlite3.connect(str(path),isolation_level=None,timeout=10)
        try:
            self.db.execute("PRAGMA journal_mode=WAL")
            self.db.execute("PRAGMA synchronous=FULL")
            self.db.execute("""CREATE TABLE IF NOT EXISTS enrollment(
                id INTEGER PRIMARY KEY CHECK(id=1),parent_path TEXT NOT NULL,
                identity TEXT NOT NULL,operator TEXT NOT NULL,endpoint TEXT NOT NULL,
                key_sha TEXT NOT NULL,checkpoint TEXT NOT NULL,external_tip TEXT NOT NULL)""")
            self.db.execute("""CREATE TABLE IF NOT EXISTS receipts(
                seq INTEGER PRIMARY KEY,nonce TEXT NOT NULL UNIQUE,
                previous TEXT NOT NULL,digest TEXT NOT NULL UNIQUE,
                evidence_digest TEXT NOT NULL,record BLOB NOT NULL)""")
            self.db.execute("BEGIN IMMEDIATE")
            want=(str(enrollment648.path.resolve()),self.identity,self.operator,self.endpoint,
                  H(pub_bytes(self.public)),self.checkpoint,self.tip)
            old=self.db.execute("SELECT parent_path,identity,operator,endpoint,key_sha,checkpoint,external_tip FROM enrollment WHERE id=1").fetchone()
            if old is None:self.db.execute("INSERT INTO enrollment VALUES(1,?,?,?,?,?,?,?)",want)
            elif old!=want:raise Hold("649 persistent enrollment substitution")
            self.db.execute("COMMIT")
        except BaseException:
            if self.db.in_transaction:self.db.execute("ROLLBACK")
            self.db.close()
            raise

    def close(self):self.db.close()

    def latest(self):
        rows=self.db.execute("SELECT seq,nonce,previous,digest,evidence_digest,record FROM receipts ORDER BY seq").fetchall()
        seq,prior=0,GENESIS
        seen=set()
        for n,nonce,previous,digest,e_digest,data in rows:
            if n!=seq+1 or previous!=prior or nonce in seen:
                raise Hold("649 historical gap, replay or rollback")
            try:record=json.loads(data)
            except (TypeError,ValueError) as exc:raise Hold("649 historical receipt malformed") from exc
            if data!=raw(record) or H(data)!=digest:
                raise Hold("649 retained signed receipt bytes changed")
            expected=body649(self.identity,self.operator,self.endpoint,self.checkpoint,
                             self.public,nonce,n,e_digest,self.tip,previous)
            if verify649(record,self.public,expected)!=digest:
                raise Hold("649 historical signer mismatch")
            prior,seq=digest,n
            seen.add(nonce)
        return seq,prior

    def consume(self,nonce,evidence,signed_response,current_external_tip,
                expected_retained_predecessor):
        if current_external_tip!=self.tip:
            raise Hold("649 external highwater rollback")
        e_digest=verify_evidence(evidence,self.public,self.identity,
                   self.operator,self.checkpoint,self.tip)
        self.db.execute("BEGIN IMMEDIATE")
        try:
            seq,prior=self.latest()
            if prior!=expected_retained_predecessor:
                raise Hold("649 retained predecessor highwater mismatch")
            nextseq=seq+1
            expected=body649(self.identity,self.operator,self.endpoint,self.checkpoint,
                             self.public,nonce,nextseq,e_digest,self.tip,prior)
            digest=verify649(signed_response,self.public,expected)
            if self.db.execute("SELECT 1 FROM receipts WHERE nonce=?",(nonce,)).fetchone():
                raise Hold("649 durable nonce replay")
            self.db.execute("INSERT INTO receipts VALUES(?,?,?,?,?,?)",
                            (nextseq,nonce,prior,digest,e_digest,raw(signed_response)))
            self.db.execute("COMMIT")
            return {"sequence":nextseq,"digest":digest,
                    "independent_finality":"HOLD","external_operator":"UNVERIFIED"}
        except BaseException:
            if self.db.in_transaction:self.db.execute("ROLLBACK")
            raise

    def recover(self,externally_retained_tip):
        seq,tip=self.latest()
        if seq<1 or not isinstance(externally_retained_tip,str) or tip!=externally_retained_tip:
            raise Hold("649 externally retained current highwater mismatch")
        return {"sequence":seq,"digest":tip,"independent_finality":"HOLD"}
