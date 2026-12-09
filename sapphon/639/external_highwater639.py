"""SAPPHON-639: externally modeled signed succession highwater.

Witness authority uses a dedicated SQLite journal and distinct Ed25519 key.
All instances are CI-managed: storage separation here is simulated, not
proof of independent external operation or finality. Current highwater MUST
be fetched from the independently retained witness at admission time.
"""
import base64
import json
import sqlite3
from pathlib import Path
from dual_highwater614 import H,Hold,raw,pub_bytes
from checkpoint619 import GENESIS
from witness_succession638 import verify_succession

DOMAIN="SAPPHON-639-external-highwater-v1"
BODY_KEYS={"domain","identity","sequence","succession_tip","previous_highwater","succession_signer"}

def verify_highwater(record,public,identity,signer_public):
    if not isinstance(record,dict) or set(record)!={"body","signature"}:
        raise Hold("signed external highwater required")
    b=record["body"]
    if not isinstance(b,dict) or set(b)!=BODY_KEYS:
        raise Hold("external highwater fields invalid")
    if b["domain"]!=DOMAIN or b["identity"]!=identity or b["succession_signer"]!=H(pub_bytes(signer_public)):
        raise Hold("external highwater enrollment mismatch")
    if type(b["sequence"]) is not int or b["sequence"]<1:
        raise Hold("external highwater sequence invalid")
    for name in ("succession_tip","previous_highwater"):
        v=b[name]
        if not isinstance(v,str) or len(v)!=64 or any(c not in "0123456789abcdef" for c in v):
            raise Hold("external highwater digest invalid")
    try:
        sig=base64.b64decode(record["signature"],validate=True)
        if len(sig)!=64:raise ValueError("signature length")
        public.verify(sig,raw(b))
    except Exception as exc: raise Hold("external highwater signature invalid") from exc
    return H(raw(record))

class Highwater639:
    def __init__(self,path,identity,external_key,succession638):
        self.path=Path(path)
        self.identity=identity
        self.key=external_key
        self.public=external_key.public_key()
        self.succession=succession638
        w=succession638.witness
        forbidden={succession638.path.resolve(),w.path.resolve(),
                   w.authority.path.resolve(),w.authority.service.path.resolve()}
        if self.path.is_symlink() or self.path.resolve() in forbidden:
            raise Hold("highwater store not independent path")
        keys=[pub_bytes(self.public),pub_bytes(succession638.public),
              pub_bytes(succession638.challenger),pub_bytes(w.public),
              pub_bytes(w.ack_public)]
        if len(set(keys))!=len(keys):raise Hold("external highwater key not distinct")
        self.db=sqlite3.connect(str(path),timeout=10,isolation_level=None)
        try:
            self.db.execute("PRAGMA journal_mode=WAL")
            self.db.execute("PRAGMA synchronous=FULL")
            self.db.execute("""CREATE TABLE IF NOT EXISTS enrollment (
                id INTEGER PRIMARY KEY CHECK(id=1), identity TEXT NOT NULL,
                external_key TEXT NOT NULL, signer TEXT NOT NULL)""")
            self.db.execute("""CREATE TABLE IF NOT EXISTS highwater (
                seq INTEGER PRIMARY KEY, succession_tip TEXT UNIQUE NOT NULL,
                previous TEXT NOT NULL, digest TEXT UNIQUE NOT NULL, record BLOB NOT NULL,
                succession_record BLOB NOT NULL)""")
            self.db.execute("BEGIN IMMEDIATE")
            want=(identity,H(pub_bytes(self.public)),H(pub_bytes(succession638.public)))
            old=self.db.execute("SELECT identity,external_key,signer FROM enrollment WHERE id=1").fetchone()
            if old is None:self.db.execute("INSERT INTO enrollment VALUES(1,?,?,?)",want)
            elif old!=want:raise Hold("external highwater enrollment substitution")
            self.db.execute("COMMIT")
        except BaseException:
            if self.db.in_transaction:self.db.execute("ROLLBACK")
            self.db.close()
            raise

    def close(self):self.db.close()

    def latest(self):
        row=self.db.execute("SELECT seq,succession_tip,previous,digest,record,succession_record FROM highwater ORDER BY seq DESC LIMIT 1").fetchone()
        if row is None:return 0,GENESIS,GENESIS,None
        seq,tip,previous,digest,data,source=row
        try:
            record=json.loads(data);succession_record=json.loads(source)
        except (TypeError,ValueError) as exc:raise Hold("external highwater malformed") from exc
        if data!=raw(record) or source!=raw(succession_record) or H(data)!=digest:
            raise Hold("external highwater bytes altered")
        if verify_highwater(record,self.public,self.identity,self.succession.public)!=digest:
            raise Hold("external highwater signature mismatch")
        if verify_succession(succession_record,self.succession.public,
                            self.succession.challenger,self.identity)!=tip:
            raise Hold("external retained original succession mismatch")
        b=record["body"]
        if (b["sequence"],b["succession_tip"],b["previous_highwater"])!=(seq,tip,previous):
            raise Hold("external highwater ancestry mismatch")
        return seq,tip,digest,record

    def observe(self):
        seq,tip,_,_=self.latest()
        local_seq,local_tip,_=self.succession.latest()
        if (seq,tip)!=(local_seq,local_tip):
            raise Hold("external highwater detects local succession rollback or unanchored commit")
        return seq,tip

    def anchor(self,succession_receipt):
        tip=verify_succession(succession_receipt,self.succession.public,
                              self.succession.challenger,self.identity)
        seq=succession_receipt["body"]["sequence"]
        self.db.execute("BEGIN IMMEDIATE")
        try:
            oldseq,oldtip,previous,_=self.latest()
            if seq!=oldseq+1:
                raise Hold("external highwater replay or skipped successor")
            if succession_receipt["body"]["previous_succession"]!=oldtip:
                raise Hold("external highwater predecessor mismatch")
            local_seq,local_tip,local_record=self.succession.latest()
            if (local_seq,local_tip)!=(seq,tip) or local_record!=succession_receipt:
                raise Hold("original succession receipt differs")
            # Validate every inherited journal before external acceptance.
            self.succession.witness.observe()
            b={"domain":DOMAIN,"identity":self.identity,"sequence":seq,
               "succession_tip":tip,"previous_highwater":previous,
               "succession_signer":H(pub_bytes(self.succession.public))}
            record={"body":b,"signature":base64.b64encode(self.key.sign(raw(b))).decode()}
            digest=verify_highwater(record,self.public,self.identity,self.succession.public)
            self.db.execute("INSERT INTO highwater VALUES(?,?,?,?,?,?)",
                            (seq,tip,previous,digest,raw(record),raw(succession_receipt)))
            self.db.execute("COMMIT")
            return {"highwater":record,"digest":digest,"sequence":seq,
                    "independent_custody":"HOLD"}
        except BaseException:
            if self.db.in_transaction:self.db.execute("ROLLBACK")
            raise
