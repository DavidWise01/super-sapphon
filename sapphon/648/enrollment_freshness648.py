"""SAPPHON-648: durable enrolled custodian + one-use remote freshness receipt.

The durable enrollment is LOCAL to this CI model, NOT external independent
custody. Caller must supply independently retained external highwater and
an out-of-band authenticated public key; successful cryptographic checking
NEVER claims an independently operated custodian.
"""
import base64
import json
import re
import sqlite3
from pathlib import Path
from dual_highwater614 import H,Hold,raw,pub_bytes
from external_custodian646 import verify_evidence
from live_custodian647 import validate_endpoint

DOMAIN="SAPPHON-648-custodian-freshness-v1"
NONCE=re.compile(r"^[a-zA-Z0-9_-]{20,128}$")
HASH=re.compile(r"^[0-9a-f]{64}$")
BODY={"domain","identity","operator","endpoint","sequence",
      "nonce","evidence_digest","external_tip"}

def message(identity,operator,endpoint,nonce,evidence_digest,external_tip,sequence=1):
    if type(sequence) is not int or sequence!=1 or not isinstance(nonce,str) or not NONCE.fullmatch(nonce):
        raise Hold("freshness nonce or sequence invalid")
    if not isinstance(evidence_digest,str) or not HASH.fullmatch(evidence_digest) or not HASH.fullmatch(external_tip):
        raise Hold("freshness digest invalid")
    validate_endpoint(endpoint)
    return {"domain":DOMAIN,"identity":identity,"operator":operator,
            "endpoint":endpoint,"sequence":sequence,"nonce":nonce,
            "evidence_digest":evidence_digest,"external_tip":external_tip}

def fixture_response(key,identity,operator,endpoint,nonce,evidence,sequence=1):
    """Synthetic test-only response, NOT an independent custody assertion."""
    import base64
    tip=H(raw(evidence))
    body=message(identity,operator,endpoint,nonce,tip,tip,sequence)
    return {"body":body,"signature":base64.b64encode(key.sign(raw(body))).decode()}

class Enrollment648:
    def __init__(self,path,identity,operator,endpoint,public,checkpoint_digest,
                 independently_retained_tip):
        if public is None or not identity or not operator:
            raise Hold("external public key and operator enrollment required")
        validate_endpoint(endpoint)
        if not isinstance(independently_retained_tip,str) or not HASH.fullmatch(independently_retained_tip):
            raise Hold("external trusted highwater required")
        if not isinstance(checkpoint_digest,str) or not HASH.fullmatch(checkpoint_digest):
            raise Hold("signed 645 checkpoint pin required")
        self.path=Path(path)
        if self.path.is_symlink():raise Hold("enrollment symlink rejected")
        self.identity,self.operator,self.endpoint=identity,operator,endpoint
        self.public=public
        self.checkpoint=checkpoint_digest
        self.tip=independently_retained_tip
        self.db=sqlite3.connect(str(path),isolation_level=None,timeout=10)
        try:
            self.db.execute("PRAGMA journal_mode=WAL")
            self.db.execute("PRAGMA synchronous=FULL")
            self.db.execute("""CREATE TABLE IF NOT EXISTS enrollment(
                id INTEGER PRIMARY KEY CHECK(id=1),identity TEXT NOT NULL,
                operator TEXT NOT NULL,endpoint TEXT NOT NULL,key_sha TEXT NOT NULL,
                checkpoint TEXT NOT NULL,highwater TEXT NOT NULL)""")
            self.db.execute("""CREATE TABLE IF NOT EXISTS challenges(
                nonce TEXT PRIMARY KEY,response_sha TEXT UNIQUE NOT NULL,
                evidence_sha TEXT NOT NULL,external_tip TEXT NOT NULL,
                response BLOB NOT NULL)""")
            self.db.execute("BEGIN IMMEDIATE")
            expected=(identity,operator,endpoint,H(pub_bytes(public)),
                      checkpoint_digest,independently_retained_tip)
            old=self.db.execute("SELECT identity,operator,endpoint,key_sha,checkpoint,highwater FROM enrollment WHERE id=1").fetchone()
            if old is None:self.db.execute("INSERT INTO enrollment VALUES(1,?,?,?,?,?,?)",expected)
            elif old!=expected:raise Hold("durable enrollment substitution or stale highwater")
            self.db.execute("COMMIT")
        except BaseException:
            if self.db.in_transaction:self.db.execute("ROLLBACK")
            self.db.close()
            raise

    def close(self):self.db.close()

    def consume(self,nonce,evidence,signed_response,current_trusted_tip):
        if current_trusted_tip!=self.tip:
            raise Hold("external highwater changed since enrollment")
        if not isinstance(evidence,dict) or not isinstance(signed_response,dict):
            raise Hold("external evidence and signed response required")
        evidence_tip=verify_evidence(evidence,self.public,self.identity,
                   self.operator,self.checkpoint,self.tip)
        if set(signed_response)!={"body","signature"}:
            raise Hold("freshness response fields invalid")
        body=signed_response["body"]
        expected=message(self.identity,self.operator,self.endpoint,nonce,
                         evidence_tip,self.tip)
        if body!=expected:
            raise Hold("freshness response challenge mismatch")
        try:
            sig=base64.b64decode(signed_response["signature"],validate=True)
            if len(sig)!=64:raise ValueError("signature length")
            self.public.verify(sig,raw(body))
        except Exception as exc:
            raise Hold("freshness challenge signature invalid") from exc
        response_bytes=raw(signed_response)
        digest=H(response_bytes)
        self.db.execute("BEGIN IMMEDIATE")
        try:
            existing=self.db.execute("SELECT 1 FROM challenges WHERE nonce=?",(nonce,)).fetchone()
            if existing:raise Hold("durable one-use challenge replay")
            self.db.execute("INSERT INTO challenges VALUES(?,?,?,?,?)",
                (nonce,digest,evidence_tip,self.tip,response_bytes))
            self.db.execute("COMMIT")
            return {"status":"SIGNED_FRESHNESS_EVIDENCE_VALID",
                    "nonce":nonce,"receipt_sha":digest,
                    "operator_independence":"UNVERIFIED",
                    "independent_finality":"HOLD"}
        except BaseException:
            if self.db.in_transaction:self.db.execute("ROLLBACK")
            raise
