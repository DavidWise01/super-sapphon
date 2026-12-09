"""SAPPHON-638 — signed one-use witness succession challenges.

Consumes an enrolled challenger's signature that binds the current 637
signed witness, the exact previous 638 succession record, sequence and nonce.
Receipt + nonce are atomically retained in a FULL-sync SQLite journal.

This is a CI-controlled model, not independent external custody. A rollback
of the 638 journal alongside its trusted retained state remains outside this
model; independently retained highwater is necessary for that guarantee.
"""
import base64
import json
import re
import sqlite3
from pathlib import Path
from dual_highwater614 import H,Hold,raw,pub_bytes
from checkpoint619 import GENESIS
from witness_highwater637 import verify_witness

DOMAIN="SAPPHON-638-witness-succession-v1"
FIELDS={"domain","identity","sequence","nonce","witness_digest",
        "previous_succession","challenger_sha","signer_sha"}

def challenge_body(identity,sequence,nonce,witness_digest,previous,challenger_public):
    if type(sequence) is not int or sequence<1:raise Hold("invalid succession sequence")
    if not isinstance(nonce,str) or not re.fullmatch(r"[A-Za-z0-9_-]{16,128}",nonce):
        raise Hold("invalid succession nonce")
    for value in (witness_digest,previous):
        if not isinstance(value,str) or len(value)!=64 or any(c not in "0123456789abcdef" for c in value):
            raise Hold("invalid succession digest")
    return {"domain":DOMAIN,"identity":identity,"sequence":sequence,
            "nonce":nonce,"witness_digest":witness_digest,
            "previous_succession":previous,
            "challenger_sha":H(pub_bytes(challenger_public))}

def sign_challenge(key,identity,sequence,nonce,witness_digest,previous):
    body=challenge_body(identity,sequence,nonce,witness_digest,previous,key.public_key())
    return base64.b64encode(key.sign(raw(body))).decode()

def check_sig(public,body,token,label):
    try:
        sig=base64.b64decode(token,validate=True)
        if len(sig)!=64:raise ValueError("bad length")
        public.verify(sig,raw(body))
    except Exception as exc:raise Hold(label+" signature invalid") from exc

def verify_succession(receipt,signer_public,challenger_public,identity):
    if not isinstance(receipt,dict) or set(receipt)!={"body","signature"}:
        raise Hold("succession receipt missing")
    body=receipt["body"]
    if not isinstance(body,dict) or set(body)!=FIELDS:
        raise Hold("succession fields invalid")
    if body["signer_sha"]!=H(pub_bytes(signer_public)):
        raise Hold("succession signer mismatch")
    expected=challenge_body(identity,body["sequence"],body["nonce"],
                            body["witness_digest"],body["previous_succession"],
                            challenger_public)
    if body!={**expected,"signer_sha":H(pub_bytes(signer_public))}:
        raise Hold("succession body mismatch")
    check_sig(signer_public,body,receipt["signature"],"succession")
    return H(raw(receipt))

class Succession638:
    def __init__(self,path,identity,signer_key,challenger_public,witness637):
        self.path=Path(path)
        self.identity=identity
        self.key=signer_key
        self.public=signer_key.public_key()
        self.challenger=challenger_public
        self.witness=witness637
        prohibited={witness637.path.resolve(),
                    witness637.authority.path.resolve(),
                    witness637.authority.service.path.resolve()}
        if self.path.is_symlink() or self.path.resolve() in prohibited:
            raise Hold("succession journal must be separate")
        if len({pub_bytes(self.public),pub_bytes(challenger_public),
                pub_bytes(witness637.public),pub_bytes(witness637.ack_public)})!=4:
            raise Hold("distinct succession keys required")
        self.db=sqlite3.connect(str(path),isolation_level=None,timeout=10)
        try:
            self.db.execute("PRAGMA journal_mode=WAL")
            self.db.execute("PRAGMA synchronous=FULL")
            self.db.execute("""CREATE TABLE IF NOT EXISTS enrollment(
                id INTEGER PRIMARY KEY CHECK(id=1), identity TEXT NOT NULL,
                signer TEXT NOT NULL, challenger TEXT NOT NULL, witness TEXT NOT NULL)""")
            self.db.execute("""CREATE TABLE IF NOT EXISTS consumed(
                seq INTEGER PRIMARY KEY, nonce TEXT UNIQUE NOT NULL,
                witness_digest TEXT UNIQUE NOT NULL, prior TEXT NOT NULL,
                digest TEXT UNIQUE NOT NULL, receipt BLOB NOT NULL)""")
            self.db.execute("BEGIN IMMEDIATE")
            expected=(identity,H(pub_bytes(self.public)),
                      H(pub_bytes(challenger_public)),H(pub_bytes(witness637.public)))
            old=self.db.execute("SELECT identity,signer,challenger,witness FROM enrollment WHERE id=1").fetchone()
            if old is None:self.db.execute("INSERT INTO enrollment VALUES(1,?,?,?,?)",expected)
            elif old!=expected:raise Hold("succession enrollment substitution")
            self.db.execute("COMMIT")
        except BaseException:
            if self.db.in_transaction:self.db.execute("ROLLBACK")
            self.db.close()
            raise

    def close(self):self.db.close()

    def latest(self):
        row=self.db.execute("SELECT seq,nonce,witness_digest,prior,digest,receipt FROM consumed ORDER BY seq DESC LIMIT 1").fetchone()
        if row is None:return 0,GENESIS,None
        seq,nonce,wd,prior,digest,data=row
        try:record=json.loads(data)
        except (TypeError,ValueError) as exc:raise Hold("succession journal malformed") from exc
        if raw(record)!=data or H(data)!=digest:
            raise Hold("succession receipt bytes changed")
        if verify_succession(record,self.public,self.challenger,self.identity)!=digest:
            raise Hold("succession digest changed")
        b=record["body"]
        if (b["sequence"],b["nonce"],b["witness_digest"],b["previous_succession"])!=(seq,nonce,wd,prior):
            raise Hold("succession journal mismatched")
        return seq,digest,record

    def consume(self,nonce,sequence,witness_record,prior_receipt,challenge_signature):
        if witness_record is None:raise Hold("signed current witness required")
        wd=verify_witness(witness_record,self.witness.public,self.witness.identity,self.witness.ack_public)
        if witness_record["body"]["sequence"]!=sequence:
            raise Hold("witness sequence mismatch")
        previous=GENESIS if prior_receipt is None else verify_succession(
                   prior_receipt,self.public,self.challenger,self.identity)
        body=challenge_body(self.identity,sequence,nonce,wd,previous,self.challenger)
        check_sig(self.challenger,body,challenge_signature,"succession challenge")
        self.db.execute("BEGIN IMMEDIATE")
        try:
            oldseq,oldtip,_=self.latest()
            if (oldseq,oldtip)!=(sequence-1,previous):
                raise Hold("retained succession predecessor missing or rolled back")
            witnessed_seq,_,actual_digest,actual_record=self.witness.latest()
            if witnessed_seq!=sequence or actual_digest!=wd or actual_record!=witness_record:
                raise Hold("current signed witness not exact retained original")
            # This checks acknowledgement and both underlying journals too.
            self.witness.observe()
            if self.db.execute("SELECT 1 FROM consumed WHERE nonce=?",(nonce,)).fetchone():
                raise Hold("one-use succession challenge replay")
            signed={**body,"signer_sha":H(pub_bytes(self.public))}
            receipt={"body":signed,"signature":base64.b64encode(self.key.sign(raw(signed))).decode()}
            tip=verify_succession(receipt,self.public,self.challenger,self.identity)
            self.db.execute("INSERT INTO consumed VALUES(?,?,?,?,?,?)",
                            (sequence,nonce,wd,previous,tip,raw(receipt)))
            self.db.execute("COMMIT")
            return {"receipt":receipt,"tip":tip,"sequence":sequence,
                    "independent_custody":"HOLD"}
        except BaseException:
            if self.db.in_transaction:self.db.execute("ROLLBACK")
            raise
