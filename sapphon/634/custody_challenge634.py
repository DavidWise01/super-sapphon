"""SAPPHON-634 — pinned 633 highwater challenge-response with durable one-use receipt.

All keys/stores are CI-owned. This is a local protocol reference, not an
independently operated service. Request signing binds nonce, checkpoint digest,
ordinal and the current externally retained acknowledgment SHA. The server
checks 633 signed exact export before consuming a nonce; its own signed
response, predecessor and nonce commit in one FULL-sync SQLite transaction.
A caller-held signed prior response refuses rollback of an older local DB.
The strict verifier requires the authentic original source journal on every
admission; audit without that journal is never promoted to challenge authority.
"""
import base64
import json
import re
import sqlite3
from pathlib import Path
from dual_highwater614 import Hold,H,raw,pub_bytes
from checkpoint619 import GENESIS,sha64

PROTO="SAPPHON-634-highwater-challenge-v1"

def nonce_ok(n):
    if not isinstance(n,str) or re.fullmatch(r"[A-Za-z0-9_-]{16,128}",n) is None:
        raise Hold("invalid challenge nonce")
    return n

def request_body(nonce,ordinal,checkpoint,prior):
    nonce_ok(nonce);sha64(checkpoint);sha64(prior)
    if type(ordinal) is not int or ordinal<1:raise Hold("invalid checkpoint ordinal")
    return {"protocol":PROTO,"nonce":nonce,"checkpoint":checkpoint,
            "ordinal":ordinal,"previous_response":prior}

def sign_request(key,nonce,ordinal,checkpoint,prior=GENESIS):
    return base64.b64encode(key.sign(raw(request_body(nonce,ordinal,checkpoint,prior)))).decode()

def check_signature(public,body,token,label):
    try:
        if not isinstance(token,str):raise ValueError("signature missing")
        sig=base64.b64decode(token,validate=True)
        if len(sig)!=64:raise ValueError("signature length")
        public.verify(sig,raw(body))
    except Exception as exc:raise Hold(label+" signature invalid") from exc

def verify_response(response,server_public,client_public,identity,nonce=None,
                    ordinal=None,checkpoint=None,prior=None):
    fields={"protocol","nonce","ordinal","checkpoint","previous_response",
            "server_sha","client_sha","identity","response_sequence"}
    if not isinstance(response,dict) or set(response)!={"body","signature"}:
        raise Hold("bad custody response")
    b=response["body"]
    if not isinstance(b,dict) or set(b)!=fields:raise Hold("bad response fields")
    if b["protocol"]!=PROTO or b["identity"]!=identity or b["server_sha"]!=H(pub_bytes(server_public)) or b["client_sha"]!=H(pub_bytes(client_public)):
        raise Hold("custody enrollment mismatch")
    nonce_ok(b["nonce"]);sha64(b["checkpoint"]);sha64(b["previous_response"])
    if type(b["ordinal"]) is not int or b["ordinal"]<1 or type(b["response_sequence"]) is not int or b["response_sequence"]<1:
        raise Hold("invalid response ordinal")
    if nonce is not None and b["nonce"]!=nonce:raise Hold("challenge substitution")
    if ordinal is not None and b["ordinal"]!=ordinal:raise Hold("source ordinal substitution")
    if checkpoint is not None and b["checkpoint"]!=checkpoint:raise Hold("checkpoint substitution")
    if prior is not None and b["previous_response"]!=prior:raise Hold("response predecessor substitution")
    check_signature(server_public,b,response["signature"],"custody response")
    return H(raw(response))

class CustodyChallenge634:
    def __init__(self,dbpath,identity,server_key,client_public,highwater):
        self.path=Path(dbpath)
        if self.path.is_symlink():raise Hold("symlinked challenge journal")
        self.identity=identity
        self.key=server_key;self.public=server_key.public_key()
        self.client=client_public;self.high=highwater
        if pub_bytes(self.public) in {pub_bytes(client_public),pub_bytes(highwater.public)}:
            raise Hold("distinct enrolled keys required")
        self.db=sqlite3.connect(str(dbpath),timeout=10,isolation_level=None)
        try:
            self.db.execute("PRAGMA journal_mode=WAL")
            self.db.execute("PRAGMA synchronous=FULL")
            self.db.execute("""CREATE TABLE IF NOT EXISTS enrollment(
                id INTEGER PRIMARY KEY CHECK(id=1),
                identity TEXT NOT NULL,server TEXT NOT NULL,client TEXT NOT NULL,
                highwater TEXT NOT NULL)""")
            self.db.execute("""CREATE TABLE IF NOT EXISTS consumed(
                seq INTEGER PRIMARY KEY, nonce TEXT UNIQUE NOT NULL,
                checkpoint TEXT NOT NULL,previous TEXT NOT NULL,
                digest TEXT UNIQUE NOT NULL,receipt BLOB NOT NULL)""")
            self.db.execute("BEGIN IMMEDIATE")
            want=(identity,H(pub_bytes(self.public)),H(pub_bytes(client_public)),
                  H(pub_bytes(highwater.public)))
            old=self.db.execute("SELECT identity,server,client,highwater FROM enrollment WHERE id=1").fetchone()
            if old is None:self.db.execute("INSERT INTO enrollment VALUES(1,?,?,?,?)",want)
            elif old!=want:raise Hold("custody challenge enrollment substitution")
            self.db.execute("COMMIT")
        except BaseException:
            if self.db.in_transaction:self.db.execute("ROLLBACK")
            self.db.close()
            raise

    def close(self):self.db.close()

    def latest(self):
        row=self.db.execute("SELECT seq,nonce,checkpoint,previous,digest,receipt FROM consumed ORDER BY seq DESC LIMIT 1").fetchone()
        if row is None:return None
        seq,nonce,checkpoint,previous,digest,data=row
        try:response=json.loads(data)
        except (ValueError,TypeError) as exc:raise Hold("retained recovery response malformed") from exc
        if data!=raw(response) or H(data)!=digest:
            raise Hold("retained recovery response altered")
        verify_response(response,self.public,self.client,self.identity,nonce=nonce,
                        checkpoint=checkpoint,prior=previous)
        if response["body"]["response_sequence"]!=seq:
            raise Hold("retained response sequence differs")
        return seq,digest,response

    def respond(self,nonce,ordinal,trusted_checkpoint,client_signature,
                retained_previous=None,previous_checkpoint=None,
                previous_ack=None,original_journal=None):
        if original_journal is None:
            raise Hold("original source journal required for strict readback")
        prior=GENESIS if retained_previous is None else verify_response(
             retained_previous,self.public,self.client,self.identity)
        body=request_body(nonce,ordinal,trusted_checkpoint,prior)
        check_signature(self.client,body,client_signature,"client challenge")
        # Authenticate signed 627 checkpoint, exact 626 response and original 625 journal BEFORE consuming.
        self.high.audit(ordinal,trusted_checkpoint,previous_checkpoint,
                        previous_ack,original_journal)
        self.db.execute("BEGIN IMMEDIATE")
        try:
            old=self.latest()
            if retained_previous is None:
                if old is not None:raise Hold("current retained response required")
                seq=1
            else:
                if old is None or old[1]!=prior:
                    raise Hold("local challenge journal rolled back or diverged")
                seq=old[0]+1
            if self.db.execute("SELECT 1 FROM consumed WHERE nonce=?",(nonce,)).fetchone():
                raise Hold("one-use recovery challenge replay")
            response_body={**body,"identity":self.identity,
                           "server_sha":H(pub_bytes(self.public)),
                           "client_sha":H(pub_bytes(self.client)),
                           "response_sequence":seq}
            record={"body":response_body,"signature":base64.b64encode(self.key.sign(raw(response_body))).decode()}
            tip=verify_response(record,self.public,self.client,self.identity,nonce,
                                ordinal,trusted_checkpoint,prior)
            self.db.execute("INSERT INTO consumed VALUES(?,?,?,?,?,?)",
                            (seq,nonce,trusted_checkpoint,prior,tip,raw(record)))
            self.db.execute("COMMIT")
            return {"status":"LOCAL_SIGNED_ONE_USE_RESPONSE","receipt":record,
                    "tip":tip,"independent_custody":"HOLD"}
        except BaseException:
            if self.db.in_transaction:self.db.execute("ROLLBACK")
            raise
