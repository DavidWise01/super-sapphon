"""SAPPHON-606: bounded, persistent nonce uniqueness index for 605 epochs.

SQLite UNIQUE/PRIMARY KEY provides global nonce uniqueness across both witness
identities. Audits stream in fixed-size batches and commit a signed hash-chain
highwater. This local index is not independently administered custody.
"""
import hashlib
import json
import sqlite3
from contextlib import closing
from pathlib import Path

from admission603 import Hold, ZERO, canon, sha, valid, pub, sign, check
from epoch605 import verify_epoch, PROTO as P605

PROTO = "SAPPHON-606-bounded-persistent-nonce-index-v1"

def _chain_update(h, raw):
    h.update(len(raw).to_bytes(8, "big"))
    h.update(raw)

class BoundedNonceIndex606:
    def __init__(self, path, index_key, trust, admission605_public,
                 expected_tip=ZERO, batch_size=128):
        if not valid(expected_tip) or not valid(admission605_public):
            raise Hold("missing retained index or 605 admission highwater")
        if not isinstance(batch_size,int) or batch_size<1 or batch_size>4096:
            raise Hold("invalid bounded batch size")
        self.path=Path(path); self.key=index_key; self.pk=pub(index_key)
        self.trust=dict(trust); self.admission605_public=admission605_public
        self.expected_tip=expected_tip; self.batch_size=batch_size
        with closing(sqlite3.connect(self.path,timeout=5)) as db:
            db.execute("PRAGMA synchronous=FULL")
            db.execute("""CREATE TABLE IF NOT EXISTS epochs606(
                ordinal INTEGER PRIMARY KEY, previous TEXT NOT NULL,
                tip TEXT NOT NULL UNIQUE, source_epoch_tip TEXT NOT NULL UNIQUE,
                evidence BLOB NOT NULL, source_receipt BLOB NOT NULL,
                nonce_index_digest TEXT NOT NULL, receipt BLOB NOT NULL)""")
            db.execute("""CREATE TABLE IF NOT EXISTS nonce606(
                nonce TEXT PRIMARY KEY, witness TEXT NOT NULL,
                witness_ordinal INTEGER NOT NULL, epoch INTEGER NOT NULL,
                query_hash TEXT NOT NULL, response_tip TEXT NOT NULL,
                predecessor_transcript TEXT NOT NULL, source_tip TEXT NOT NULL,
                UNIQUE(witness,witness_ordinal),
                FOREIGN KEY(epoch) REFERENCES epochs606(ordinal))""")
            db.execute("CREATE INDEX IF NOT EXISTS nonce606_epoch ON nonce606(epoch)")
            db.commit()
        self.audit()

    def _rows_for_bundle(self,bundle,info,epoch):
        rows=[]
        for side in ("a","b"):
            item=bundle[side]
            query=item["original_query"]
            nonce=query["body"]["nonce"]
            rows.append({
                "nonce":nonce,"witness":self.trust["identity_"+side],
                "witness_ordinal":epoch,"epoch":epoch,
                "query_hash":sha(query),
                "response_tip":sha(item["original_response"]),
                "predecessor_transcript":info[side]["predecessor_transcript"],
                "source_tip":info["source_tip"]})
        return rows

    def _rows_digest(self,db,epoch):
        h=hashlib.sha256()
        cur=db.execute("""SELECT nonce,witness,witness_ordinal,epoch,query_hash,
            response_tip,predecessor_transcript,source_tip
            FROM nonce606 WHERE epoch=? ORDER BY witness""",(epoch,))
        count=0
        while True:
            batch=cur.fetchmany(self.batch_size)
            if not batch: break
            for row in batch:
                raw=canon(dict(zip(("nonce","witness","witness_ordinal","epoch",
                    "query_hash","response_tip","predecessor_transcript","source_tip"),row)))
                _chain_update(h,raw); count+=1
        return count,h.hexdigest()

    def _audit(self,db,pinned):
        cur=db.execute("""SELECT ordinal,previous,tip,source_epoch_tip,evidence,
            source_receipt,nonce_index_digest,receipt FROM epochs606 ORDER BY ordinal""")
        prior=ZERO
        predecessor={"source":ZERO,"a":ZERO,"b":ZERO,
                      "transcript_a":ZERO,"transcript_b":ZERO}
        count=0
        while True:
            batch=cur.fetchmany(self.batch_size)
            if not batch: break
            for ordinal,previous,tip,source_tip,source_605_previous,raw_e,raw_605,nonce_digest,raw_receipt in batch:
                try:
                    bundle=json.loads(raw_e); src_receipt=json.loads(raw_605)
                    cert=json.loads(raw_receipt)
                    info=verify_epoch(bundle,self.trust,count+1,predecessor)
                    source_body=check(src_receipt,self.admission605_public)
                    if (source_body.get("protocol")!="SAPPHON-605-persistent-challenge-v1"
                        or source_body.get("ordinal")!=count+1
                        or source_body.get("previous_admission_tip")!=state["source_605_tip"]\n                or source_body.get("previous_source_tip")!=state["predecessor"]["source"]\n                or source_body.get("source_tip")!=info["source_tip"]
                        or source_body.get("witness_a_tip")!=info["a"]["witness_tip"]
                        or source_body.get("witness_b_tip")!=info["b"]["witness_tip"]):
                        raise Hold("source 605 admission receipt mismatch")
                    n,d=self._rows_digest(db,count+1)
                    if n!=2 or d!=nonce_digest:
                        raise Hold("missing, extra or altered nonce index row")
                    expected=dict(protocol=PROTO,ordinal=count+1,
                        previous_index_tip=prior,source_epoch_tip=source_tip,
                        source_receipt_tip=sha(src_receipt),source_tip=info["source_tip"],
                        nonce_index_digest=d,nonce_count=n,
                        witness_a_tip=info["a"]["witness_tip"],
                        witness_b_tip=info["b"]["witness_tip"],
                        response_a_tip=info["a"]["response_tip"],
                        response_b_tip=info["b"]["response_tip"],
                        enrollment_digest=self.trust["enrollment"],index_public=self.pk)
                    body=check(cert,self.pk)
                    if (ordinal!=count+1 or previous!=prior or tip!=sha(cert)
                        or source_tip!=sha(src_receipt) or canon(bundle)!=raw_e
                        or canon(src_receipt)!=raw_605 or canon(cert)!=raw_receipt
                        or body!=expected):
                        raise Hold("altered signed bounded-index epoch")
                    predecessor={"source":info["source_tip"],
                        "a":info["a"]["witness_tip"],"b":info["b"]["witness_tip"],
                        "transcript_a":info["a"]["response_tip"],
                        "transcript_b":info["b"]["response_tip"]}
                    prior=tip; prior_605=source_tip; count+=1
                except (KeyError,TypeError,ValueError) as exc:
                    raise Hold("malformed bounded-index ancestry") from exc
        nonce_count=db.execute("SELECT COUNT(*) FROM nonce606").fetchone()[0]
        if nonce_count!=count*2:
            raise Hold("orphaned or missing nonce index rows")
        orphan=db.execute("""SELECT COUNT(*) FROM nonce606 n LEFT JOIN epochs606 e
            ON e.ordinal=n.epoch WHERE e.ordinal IS NULL""").fetchone()[0]
        if orphan: raise Hold("orphaned nonce index entry")
        if prior!=pinned: raise Hold("external bounded-index highwater mismatch")
        return {"count":count,"tip":prior,"predecessor":predecessor,"source_605_tip":prior_605}

    def audit(self):
        with closing(sqlite3.connect(self.path,timeout=5)) as db:
            return self._audit(db,self.expected_tip)

    def admit(self,bundle,source_605_receipt,expected_previous_tip):
        if expected_previous_tip!=self.expected_tip:
            raise Hold("stale external bounded-index predecessor")
        source_body=check(source_605_receipt,self.admission605_public)
        with closing(sqlite3.connect(self.path,timeout=5)) as db:
            db.execute("PRAGMA synchronous=FULL"); db.execute("BEGIN IMMEDIATE")
            state=self._audit(db,self.expected_tip)
            ordinal=state["count"]+1
            info=verify_epoch(bundle,self.trust,ordinal,state["predecessor"])
            if (source_body.get("ordinal")!=ordinal
                or source_body.get("source_tip")!=info["source_tip"]
                or source_body.get("previous_source_tip")!=state["predecessor"]["source"]
                or source_body.get("witness_a_tip")!=info["a"]["witness_tip"]
                or source_body.get("witness_b_tip")!=info["b"]["witness_tip"]):
                raise Hold("605 signed epoch receipt does not match exact evidence")
            rows=self._rows_for_bundle(bundle,info,ordinal)
            for r in rows:
                db.execute("""INSERT INTO nonce606 VALUES(?,?,?,?,?,?,?,?)""",
                    (r["nonce"],r["witness"],r["witness_ordinal"],r["epoch"],
                     r["query_hash"],r["response_tip"],r["predecessor_transcript"],
                     r["source_tip"]))
            n,d=self._rows_digest(db,ordinal)
            body=dict(protocol=PROTO,ordinal=ordinal,
                previous_index_tip=state["tip"],source_epoch_tip=sha(source_605_receipt),
                source_receipt_tip=sha(source_605_receipt),source_tip=info["source_tip"],
                nonce_index_digest=d,nonce_count=n,
                witness_a_tip=info["a"]["witness_tip"],
                witness_b_tip=info["b"]["witness_tip"],
                response_a_tip=info["a"]["response_tip"],
                response_b_tip=info["b"]["response_tip"],
                enrollment_digest=self.trust["enrollment"],index_public=self.pk)
            receipt=sign(self.key,body); tip=sha(receipt)
            db.execute("INSERT INTO epochs606 VALUES(?,?,?,?,?,?,?,?,?)",
                (ordinal,state["tip"],tip,sha(source_605_receipt),canon(bundle),
                 canon(source_605_receipt),d,canon(receipt)))
            self.interrupt("before_commit")
            db.commit(); self.expected_tip=tip
            return receipt

    def interrupt(self,stage):
        pass
