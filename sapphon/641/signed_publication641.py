"""SAPPHON-641: signed publication receipt for the exact 640 paired record.

Publication is a CI-controlled, separately keyed SQLite reference journal.
The durable receipt may be recovered after interruption without re-signing.
It does NOT prove GitHub Pages delivery or external independent custody.
"""
import base64
import json
import sqlite3
from pathlib import Path
from dual_highwater614 import H,Hold,raw,pub_bytes
from checkpoint619 import GENESIS

DOMAIN="SAPPHON-641-signed-pair-publication-v1"
FIELDS={"domain","identity","sequence","pair_digest","pair_tip",
        "previous_publication","publisher_sha"}

def verify_publication(record,public,identity):
    if not isinstance(record,dict) or set(record)!={"body","signature"}:
        raise Hold("signed publication required")
    b=record["body"]
    if not isinstance(b,dict) or set(b)!=FIELDS or b["domain"]!=DOMAIN or b["identity"]!=identity:
        raise Hold("publication fields or identity invalid")
    if b["publisher_sha"]!=H(pub_bytes(public)):
        raise Hold("publication enrollment mismatch")
    if type(b["sequence"]) is not int or b["sequence"]<1:
        raise Hold("publication sequence invalid")
    for k in ("pair_digest","pair_tip","previous_publication"):
        s=b[k]
        if not isinstance(s,str) or len(s)!=64 or any(c not in "0123456789abcdef" for c in s):
            raise Hold("publication digest invalid")
    try:
        sig=base64.b64decode(record["signature"],validate=True)
        if len(sig)!=64:raise ValueError("signature length")
        public.verify(sig,raw(b))
    except Exception as exc:
        raise Hold("publication signature invalid") from exc
    return H(raw(record))

class Publication641:
    def __init__(self,path,identity,key,paired640):
        self.path=Path(path)
        self.identity=identity
        self.key=key
        self.public=key.public_key()
        self.paired=paired640
        a,b=paired640.a,paired640.b
        forbidden={paired640.path.resolve(),a.path.resolve(),b.path.resolve(),
                   a.succession.path.resolve()}
        if self.path.is_symlink() or self.path.resolve() in forbidden:
            raise Hold("publication path must be separate")
        if pub_bytes(self.public) in {pub_bytes(a.public),pub_bytes(b.public),
                                       pub_bytes(a.succession.public)}:
            raise Hold("publisher key must be distinct")
        self.db=sqlite3.connect(str(path),timeout=10,isolation_level=None)
        try:
            self.db.execute("PRAGMA journal_mode=WAL")
            self.db.execute("PRAGMA synchronous=FULL")
            self.db.execute("""CREATE TABLE IF NOT EXISTS enrollment(
                id INTEGER PRIMARY KEY CHECK(id=1),
                identity TEXT NOT NULL,publisher TEXT NOT NULL,
                witness_a TEXT NOT NULL,witness_b TEXT NOT NULL)""")
            self.db.execute("""CREATE TABLE IF NOT EXISTS published(
                seq INTEGER PRIMARY KEY,pair_digest TEXT UNIQUE NOT NULL,
                pair_tip TEXT NOT NULL,previous TEXT NOT NULL,
                digest TEXT UNIQUE NOT NULL,receipt BLOB NOT NULL,
                exact_pair BLOB NOT NULL)""")
            self.db.execute("BEGIN IMMEDIATE")
            expected=(identity,H(pub_bytes(self.public)),
                      H(pub_bytes(a.public)),H(pub_bytes(b.public)))
            old=self.db.execute("SELECT identity,publisher,witness_a,witness_b FROM enrollment WHERE id=1").fetchone()
            if old is None:self.db.execute("INSERT INTO enrollment VALUES(1,?,?,?,?)",expected)
            elif old!=expected:raise Hold("publication enrollment substitution")
            self.db.execute("COMMIT")
        except BaseException:
            if self.db.in_transaction:self.db.execute("ROLLBACK")
            self.db.close()
            raise

    def close(self):self.db.close()

    def _pair(self,sequence):
        row=self.paired.db.execute("SELECT tip,digest,record FROM paired WHERE seq=?",(sequence,)).fetchone()
        if row is None:raise Hold("exact paired predecessor missing")
        tip,digest,data=row
        try:pair=json.loads(data)
        except (TypeError,ValueError) as exc:raise Hold("exact paired record malformed") from exc
        if data!=raw(pair) or digest!=H(data):
            raise Hold("exact paired record substituted")
        if pair.get("sequence")!=sequence or pair.get("tip")!=tip:
            raise Hold("exact pair sequence mismatch")
        return tip,digest,data

    def latest(self):
        row=self.db.execute("SELECT seq,pair_digest,pair_tip,previous,digest,receipt,exact_pair FROM published ORDER BY seq DESC LIMIT 1").fetchone()
        if row is None:return 0,GENESIS,GENESIS,None
        seq,pair_digest,tip,previous,digest,data,pair_bytes=row
        try:record=json.loads(data);pair=json.loads(pair_bytes)
        except (TypeError,ValueError) as exc:raise Hold("publication journal malformed") from exc
        if raw(record)!=data or raw(pair)!=pair_bytes or H(pair_bytes)!=pair_digest or H(data)!=digest:
            raise Hold("publication original bytes altered")
        if verify_publication(record,self.public,self.identity)!=digest:
            raise Hold("publication signature mismatch")
        body=record["body"]
        if (body["sequence"],body["pair_digest"],body["pair_tip"],body["previous_publication"])!=(seq,pair_digest,tip,previous):
            raise Hold("publication ancestry mismatch")
        return seq,pair_digest,digest,record

    def publish(self,interrupt_after_commit=False):
        """Commit signature plus exact pair atomically; later readback never signs again."""
        self.db.execute("BEGIN IMMEDIATE")
        try:
            oldseq,_,old_digest,_=self.latest()
            seq,tip=self.paired.observe()
            if seq!=oldseq+1:
                raise Hold("stale publication, skipped successor or competing branch")
            pair_tip,pair_digest,pair_bytes=self._pair(seq)
            if pair_tip!=tip or pair_digest!=self.paired.latest()[2]:
                raise Hold("paired highwater changed")
            body={"domain":DOMAIN,"identity":self.identity,
                  "sequence":seq,"pair_digest":pair_digest,"pair_tip":tip,
                  "previous_publication":old_digest,
                  "publisher_sha":H(pub_bytes(self.public))}
            record={"body":body,
                    "signature":base64.b64encode(self.key.sign(raw(body))).decode()}
            digest=verify_publication(record,self.public,self.identity)
            self.db.execute("INSERT INTO published VALUES(?,?,?,?,?,?,?)",
                            (seq,pair_digest,tip,old_digest,digest,raw(record),pair_bytes))
            self.db.execute("COMMIT")
            if interrupt_after_commit:
                raise Hold("simulated interruption after durable publication commit")
            return {"receipt":record,"digest":digest,"sequence":seq,
                    "independent_custody":"HOLD","hosted_publication":"UNVERIFIED"}
        except BaseException:
            if self.db.in_transaction:self.db.execute("ROLLBACK")
            raise

    def recover(self,retained_receipt):
        seq,pair_digest,digest,record=self.latest()
        if seq==0 or retained_receipt!=record:
            raise Hold("original signed publication readback required")
        if verify_publication(retained_receipt,self.public,self.identity)!=digest:
            raise Hold("publication signature mismatch")
        current_seq,tip=self.paired.observe()
        pair_tip,current_digest,_=self._pair(seq)
        if (current_seq,tip,current_digest)!=(seq,pair_tip,pair_digest):
            raise Hold("published history rolled back or competing fork")
        return {"receipt":record,"digest":digest,"sequence":seq,
                "independent_custody":"HOLD","hosted_publication":"UNVERIFIED"}
