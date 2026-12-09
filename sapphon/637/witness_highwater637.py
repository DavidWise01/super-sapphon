"""SAPPHON-637 — separately signed witness highwater and dual-local rollback refusal.

The witness store is a separate persistence domain in this test harness, but
all keys and stores are CI-controlled. This is NOT external independent finality.
If the witness store itself is rolled back, a separate independently retained
pin or operator is still required to detect it.
"""
import base64
import json
import sqlite3
from pathlib import Path
from dual_highwater614 import H, Hold, raw, pub_bytes
from checkpoint619 import GENESIS
from retained_pin635 import verify_pin

DOMAIN = "SAPPHON-637-witness-highwater-v1"

def verify_witness(record, public, identity, ack_public):
    if not isinstance(record, dict) or set(record) != {"body", "signature"}:
        raise Hold("signed witness record required")
    b=record["body"]
    if not isinstance(b,dict) or set(b)!={"domain","identity","sequence","ack_tip",
                                          "previous_witness","authority_sha"}:
        raise Hold("witness fields invalid")
    if b["domain"]!=DOMAIN or b["identity"]!=identity or b["authority_sha"]!=H(pub_bytes(ack_public)):
        raise Hold("witness enrollment mismatch")
    if type(b["sequence"]) is not int or b["sequence"]<1:
        raise Hold("witness sequence invalid")
    for name in ("ack_tip","previous_witness"):
        h=b[name]
        if not isinstance(h,str) or len(h)!=64 or any(x not in "0123456789abcdef" for x in h):
            raise Hold("witness digest malformed")
    try:
        sig=base64.b64decode(record["signature"],validate=True)
        if len(sig)!=64: raise ValueError("bad length")
        public.verify(sig,raw(b))
    except Exception as exc:
        raise Hold("witness signature invalid") from exc
    return H(raw(record))

class Witness637:
    def __init__(self, path, identity, witness_key, authority636):
        self.path=Path(path)
        self.authority=authority636
        self.identity=identity
        self.key=witness_key
        self.public=witness_key.public_key()
        self.ack_public=authority636.public
        localpaths={authority636.path.resolve(),authority636.service.path.resolve()}
        if self.path.is_symlink() or self.path.resolve() in localpaths:
            raise Hold("witness store not separate from local journals")
        if pub_bytes(self.public) in {
            pub_bytes(self.ack_public),
            pub_bytes(authority636.service.public),
            pub_bytes(authority636.service.client),
            pub_bytes(authority636.service.high.public)
        }: raise Hold("witness signing key not separate")
        self.db=sqlite3.connect(str(path),timeout=10,isolation_level=None)
        try:
            self.db.execute("PRAGMA journal_mode=WAL")
            self.db.execute("PRAGMA synchronous=FULL")
            self.db.execute("""CREATE TABLE IF NOT EXISTS enrollment(
                id INTEGER PRIMARY KEY CHECK(id=1), identity TEXT NOT NULL,
                witness TEXT NOT NULL, authority TEXT NOT NULL)""")
            self.db.execute("""CREATE TABLE IF NOT EXISTS witnessed(
                seq INTEGER PRIMARY KEY, ack_tip TEXT UNIQUE NOT NULL,
                previous TEXT NOT NULL, digest TEXT UNIQUE NOT NULL,
                record BLOB NOT NULL)""")
            self.db.execute("BEGIN IMMEDIATE")
            want=(identity,H(pub_bytes(self.public)),H(pub_bytes(self.ack_public)))
            old=self.db.execute("SELECT identity,witness,authority FROM enrollment WHERE id=1").fetchone()
            if old is None:self.db.execute("INSERT INTO enrollment VALUES(1,?,?,?)",want)
            elif old!=want:raise Hold("witness enrollment substitution")
            self.db.execute("COMMIT")
        except BaseException:
            if self.db.in_transaction:self.db.execute("ROLLBACK")
            self.db.close()
            raise

    def close(self): self.db.close()

    def latest(self):
        row=self.db.execute("SELECT seq,ack_tip,previous,digest,record FROM witnessed ORDER BY seq DESC LIMIT 1").fetchone()
        if row is None:return 0,GENESIS,GENESIS,None
        seq,tip,previous,digest,data=row
        try:rec=json.loads(data)
        except (TypeError,ValueError) as exc:raise Hold("witness record malformed") from exc
        if raw(rec)!=data or H(data)!=digest:
            raise Hold("retained witness bytes altered")
        if verify_witness(rec,self.public,self.identity,self.ack_public)!=digest:
            raise Hold("witness digest invalid")
        b=rec["body"]
        if (b["sequence"],b["ack_tip"],b["previous_witness"])!=(seq,tip,previous):
            raise Hold("witness record mismatches journal")
        return seq,tip,digest,rec

    def observe(self):
        """Every admission must query the retained witness first; missing
        predecessor, unacknowledged local tip or dual rollback fails closed."""
        seq,tip,_,_=self.latest()
        ack_seq,ack_tip,_=self.authority.latest()
        local=self.authority.service.latest()
        local_seq,local_tip=(0,GENESIS) if local is None else (local[0],local[1])
        if (seq,tip)!=(ack_seq,ack_tip):
            raise Hold("signed witness detects authority rollback or unobserved ack")
        if (seq,tip)!=(local_seq,local_tip):
            raise Hold("signed witness detects challenge rollback or unanchored response")
        return seq,tip

    def witness(self, ack_pin):
        """Append exactly one 636-acknowledged successor; never re-sign prior."""
        ack_seq,ack_tip=verify_pin(ack_pin,self.ack_public,self.identity)
        self.db.execute("BEGIN IMMEDIATE")
        try:
            oldseq,oldtip,prior,_=self.latest()
            if ack_seq!=oldseq+1:
                raise Hold("witness replay, omission or non-successor")
            authority_seq,authority_tip,current_pin=self.authority.latest()
            if (authority_seq,authority_tip)!=(ack_seq,ack_tip) or current_pin!=ack_pin:
                raise Hold("authority signed acknowledgement not exact")
            local=self.authority.service.latest()
            if local is None or (local[0],local[1])!=(ack_seq,ack_tip):
                raise Hold("challenge journal not exact acknowledged successor")
            if oldseq>0:
                previous=self.db.execute("SELECT ack_tip FROM witnessed WHERE seq=?",(oldseq,)).fetchone()
                if previous is None or previous[0]!=oldtip:
                    raise Hold("witness predecessor missing")
            b={"domain":DOMAIN,"identity":self.identity,
               "sequence":ack_seq,"ack_tip":ack_tip,
               "previous_witness":prior,"authority_sha":H(pub_bytes(self.ack_public))}
            rec={"body":b,"signature":base64.b64encode(self.key.sign(raw(b))).decode()}
            digest=verify_witness(rec,self.public,self.identity,self.ack_public)
            self.db.execute("INSERT INTO witnessed VALUES(?,?,?,?,?)",
                            (ack_seq,ack_tip,prior,digest,raw(rec)))
            self.db.execute("COMMIT")
            return {"witness":rec,"digest":digest,"sequence":ack_seq,
                    "independent_custody":"HOLD"}
        except BaseException:
            if self.db.in_transaction:self.db.execute("ROLLBACK")
            raise
