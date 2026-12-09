"""SAPPHON-642: independently read-back signed publication receipt (protocol model).

A caller supplies bytes retrieved from a publication endpoint, NOT a local
publisher object. Verification binds exact canonical signed bytes to 641's
original committed receipt and 640's paired highwater. A separate FULL-sync
ledger retains the readback receipt and refuses stale replay. This CI test
uses simulated retrieved bytes; neither GitHub Pages receipt delivery nor
independently operated custody is established by these tests.
"""
import json
import sqlite3
from pathlib import Path
from dual_highwater614 import H, Hold, raw
from checkpoint619 import GENESIS
from signed_publication641 import verify_publication

DOMAIN="SAPPHON-642-readback-v1"

class Readback642:
    def __init__(self,path,publication641):
        self.path=Path(path)
        self.pub=publication641
        prohibited={publication641.path.resolve(),
                    publication641.paired.path.resolve(),
                    publication641.paired.a.path.resolve(),
                    publication641.paired.b.path.resolve()}
        if self.path.is_symlink() or self.path.resolve() in prohibited:
            raise Hold("readback ledger must be separate")
        self.db=sqlite3.connect(str(path),timeout=10,isolation_level=None)
        try:
            self.db.execute("PRAGMA journal_mode=WAL")
            self.db.execute("PRAGMA synchronous=FULL")
            self.db.execute("""CREATE TABLE IF NOT EXISTS enrollment(
                id INTEGER PRIMARY KEY CHECK(id=1),
                identity TEXT NOT NULL, publisher_sha TEXT NOT NULL)""")
            self.db.execute("""CREATE TABLE IF NOT EXISTS observed(
                seq INTEGER PRIMARY KEY,publication_digest TEXT UNIQUE NOT NULL,
                prior TEXT NOT NULL,observation_digest TEXT UNIQUE NOT NULL,
                remote_bytes BLOB NOT NULL, observation BLOB NOT NULL)""")
            self.db.execute("BEGIN IMMEDIATE")
            from dual_highwater614 import pub_bytes
            expected=(publication641.identity,H(pub_bytes(publication641.public)))
            previous=self.db.execute("SELECT identity,publisher_sha FROM enrollment WHERE id=1").fetchone()
            if previous is None:self.db.execute("INSERT INTO enrollment VALUES(1,?,?)",expected)
            elif previous!=expected:raise Hold("readback publisher enrollment substitution")
            self.db.execute("COMMIT")
        except BaseException:
            if self.db.in_transaction:self.db.execute("ROLLBACK")
            self.db.close()
            raise

    def close(self):self.db.close()

    def latest(self):
        row=self.db.execute("SELECT seq,publication_digest,prior,observation_digest,remote_bytes,observation FROM observed ORDER BY seq DESC LIMIT 1").fetchone()
        if row is None:return 0,GENESIS,GENESIS,None
        seq,digest,prior,observation_digest,remote_bytes,body_bytes=row
        try:
            observed=json.loads(body_bytes)
            remote=json.loads(remote_bytes)
        except (TypeError,ValueError) as exc:raise Hold("readback retained bytes malformed") from exc
        if raw(observed)!=body_bytes or raw(remote)!=remote_bytes:
            raise Hold("readback retained bytes noncanonical")
        if observed!={"domain":DOMAIN,"sequence":seq,
                     "publication_digest":digest,"previous_observation":prior}:
            raise Hold("readback ancestry altered")
        if H(body_bytes)!=observation_digest or H(remote_bytes)!=digest:
            raise Hold("readback retained digest altered")
        if verify_publication(remote,self.pub.public,self.pub.identity)!=digest:
            raise Hold("readback retained signature invalid")
        return seq,digest,observation_digest,observed

    def consume(self,retrieved_bytes):
        """Reject missing, altered, stale, or local-only publication evidence.

        The caller must provide immutable bytes actually returned by a chosen
        retrieval transport. The transport must independently authenticate
        source and freshness; this reference class cannot establish it.
        """
        if not isinstance(retrieved_bytes,bytes) or not retrieved_bytes:
            raise Hold("remote publication bytes required")
        try:remote=json.loads(retrieved_bytes)
        except (ValueError,TypeError) as exc:raise Hold("remote publication malformed") from exc
        if raw(remote)!=retrieved_bytes:
            raise Hold("remote publication noncanonical")
        remote_digest=verify_publication(remote,self.pub.public,self.pub.identity)
        b=remote["body"]
        seq=b["sequence"]
        self.db.execute("BEGIN IMMEDIATE")
        try:
            oldseq,_,prior,_=self.latest()
            if seq!=oldseq+1:
                raise Hold("stale remote publication or non-successor")
            retained_seq,pair_digest,local_digest,local_receipt=self.pub.latest()
            if (seq,remote_digest,remote)!=(retained_seq,local_digest,local_receipt):
                raise Hold("remote readback does not match original signed publication")
            # Never promote a signed record when its two witnesses or exact pair
            # have been rolled back.
            pairseq,tip=self.pub.paired.observe()
            if pairseq!=seq or tip!=b["pair_tip"] or self.pub.paired.latest()[2]!=pair_digest:
                raise Hold("remote publication paired ancestry mismatch")
            observation={"domain":DOMAIN,"sequence":seq,
                         "publication_digest":remote_digest,
                         "previous_observation":prior}
            observation_digest=H(raw(observation))
            self.db.execute("INSERT INTO observed VALUES(?,?,?,?,?,?)",
                            (seq,remote_digest,prior,observation_digest,
                             retrieved_bytes,raw(observation)))
            self.db.execute("COMMIT")
            return {"sequence":seq,"publication_digest":remote_digest,
                    "observation_digest":observation_digest,
                    "retrieval":"CALLER_PROVIDED_BYTES",
                    "external_source_verified":False,
                    "independent_custody":"HOLD"}
        except BaseException:
            if self.db.in_transaction:self.db.execute("ROLLBACK")
            raise
