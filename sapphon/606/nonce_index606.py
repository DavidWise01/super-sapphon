"""SAPPHON-606: bounded persistent nonce index for SAPPHON-605 epochs.

SQLite uniqueness enforces cross-witness nonce uniqueness. All historical
scans stream in fixed-size batches. A signed highwater binds exact nonce rows
and the independently signed 605 source-admission chain.
"""
import hashlib
import json
import sqlite3
from pathlib import Path
from contextlib import closing

from admission603 import Hold, ZERO, canon, sha, valid, pub, sign, check
from epoch605 import verify_epoch

PROTO = "SAPPHON-606-bounded-persistent-nonce-index-v1"
P605 = "SAPPHON-605-persistent-challenge-v1"


def _feed(h, raw):
    h.update(len(raw).to_bytes(8, "big"))
    h.update(raw)


class BoundedNonceIndex606:
    def __init__(self, path, key, trust, admission605_public,
                 expected_tip=ZERO, batch_size=128):
        if not valid(expected_tip) or not valid(admission605_public):
            raise Hold("missing enrolled 605 key or external 606 highwater")
        if type(batch_size) is not int or not 1 <= batch_size <= 4096:
            raise Hold("invalid bounded batch size")
        self.path = Path(path)
        self.key = key
        self.pk = pub(key)
        self.trust = dict(trust)
        self.admission605_public = admission605_public
        self.expected_tip = expected_tip
        self.batch_size = batch_size
        with closing(sqlite3.connect(self.path, timeout=5)) as db:
            db.execute("PRAGMA synchronous=FULL")
            db.execute("""CREATE TABLE IF NOT EXISTS epochs606(
                ordinal INTEGER PRIMARY KEY,
                previous TEXT NOT NULL,
                tip TEXT NOT NULL UNIQUE,
                source_epoch_tip TEXT NOT NULL UNIQUE,
                source_605_predecessor_tip TEXT NOT NULL,
                evidence BLOB NOT NULL,
                source_receipt BLOB NOT NULL,
                nonce_index_digest TEXT NOT NULL,
                receipt BLOB NOT NULL)""")
            db.execute("""CREATE TABLE IF NOT EXISTS nonce606(
                nonce TEXT PRIMARY KEY,
                witness TEXT NOT NULL,
                witness_ordinal INTEGER NOT NULL,
                epoch INTEGER NOT NULL,
                query_hash TEXT NOT NULL,
                response_tip TEXT NOT NULL,
                predecessor_transcript TEXT NOT NULL,
                source_tip TEXT NOT NULL,
                UNIQUE(witness, witness_ordinal))""")
            db.execute("CREATE INDEX IF NOT EXISTS nonce606_epoch ON nonce606(epoch)")
            db.commit()
        self.audit()

    def _rows(self, bundle, info, ordinal):
        result = []
        for side in ("a", "b"):
            item = bundle[side]
            result.append({
                "nonce": item["original_query"]["body"]["nonce"],
                "witness": self.trust["identity_" + side],
                "witness_ordinal": ordinal,
                "epoch": ordinal,
                "query_hash": sha(item["original_query"]),
                "response_tip": sha(item["original_response"]),
                "predecessor_transcript": info[side]["predecessor_transcript"],
                "source_tip": info["source_tip"]})
        return result

    def _index_digest(self, db, ordinal):
        cursor = db.execute("""SELECT nonce,witness,witness_ordinal,epoch,
            query_hash,response_tip,predecessor_transcript,source_tip
            FROM nonce606 WHERE epoch=? ORDER BY witness""", (ordinal,))
        h = hashlib.sha256()
        count = 0
        while True:
            rows = cursor.fetchmany(self.batch_size)
            if not rows:
                break
            for row in rows:
                obj = dict(zip(("nonce","witness","witness_ordinal","epoch",
                    "query_hash","response_tip","predecessor_transcript","source_tip"), row))
                _feed(h, canon(obj))
                count += 1
        return count, h.hexdigest()

    def _audit(self, db, pinned):
        cursor = db.execute("""SELECT ordinal,previous,tip,source_epoch_tip,
            source_605_predecessor_tip,evidence,source_receipt,
            nonce_index_digest,receipt FROM epochs606 ORDER BY ordinal""")
        prior_index = ZERO
        prior_605 = ZERO
        predecessor = {"source": ZERO, "a": ZERO, "b": ZERO,
                       "transcript_a": ZERO, "transcript_b": ZERO}
        count = 0
        while True:
            batch = cursor.fetchmany(self.batch_size)
            if not batch:
                break
            for (ordinal, previous, tip, source_epoch_tip, source_605_previous,
                 raw_evidence, raw_605, nonce_digest, raw_receipt) in batch:
                try:
                    bundle = json.loads(raw_evidence)
                    source_receipt = json.loads(raw_605)
                    receipt = json.loads(raw_receipt)
                    info = verify_epoch(bundle, self.trust, count + 1, predecessor)
                    source_body = check(source_receipt, self.admission605_public)
                    if (source_body.get("protocol") != P605
                        or source_body.get("ordinal") != count + 1
                        or source_body.get("previous_admission_tip") != prior_605
                        or source_605_previous != prior_605
                        or source_body.get("previous_source_tip") != predecessor["source"]
                        or source_body.get("source_tip") != info["source_tip"]
                        or source_body.get("evidence_sha256") != sha(raw_evidence)
                        or source_body.get("witness_a_tip") != info["a"]["witness_tip"]
                        or source_body.get("witness_b_tip") != info["b"]["witness_tip"]
                        or source_body.get("response_a_tip") != info["a"]["response_tip"]
                        or source_body.get("response_b_tip") != info["b"]["response_tip"]):
                        raise Hold("original SAPPHON-605 admission chain mismatch")
                    nonce_count, index_digest = self._index_digest(db, count + 1)
                    if nonce_count != 2 or index_digest != nonce_digest:
                        raise Hold("missing, extra or altered nonce-index row")
                    expected = dict(
                        protocol=PROTO, ordinal=count + 1,
                        previous_index_tip=prior_index,
                        source_epoch_tip=source_epoch_tip,
                        source_receipt_tip=sha(source_receipt),
                        source_tip=info["source_tip"],
                        nonce_index_digest=index_digest, nonce_count=nonce_count,
                        witness_a_tip=info["a"]["witness_tip"],
                        witness_b_tip=info["b"]["witness_tip"],
                        response_a_tip=info["a"]["response_tip"],
                        response_b_tip=info["b"]["response_tip"],
                        enrollment_digest=self.trust["enrollment"],
                        index_public=self.pk)
                    body = check(receipt, self.pk)
                    if (ordinal != count + 1 or previous != prior_index
                        or tip != sha(receipt)
                        or source_epoch_tip != sha(source_receipt)
                        or canon(bundle) != raw_e
                        or canon(source_receipt) != raw_605
                        or canon(receipt) != raw_receipt
                        or body != expected):
                        raise Hold("signed bounded-index epoch changed")
                    predecessor = {
                        "source": info["source_tip"],
                        "a": info["a"]["witness_tip"],
                        "b": info["b"]["witness_tip"],
                        "transcript_a": info["a"]["response_tip"],
                        "transcript_b": info["b"]["response_tip"]}
                    prior_index = tip
                    prior_605 = source_epoch_tip
                    count += 1
                except (KeyError, TypeError, ValueError) as exc:
                    raise Hold("malformed signed bounded-index history") from exc
        total = db.execute("SELECT COUNT(*) FROM nonce606").fetchone()[0]
        if total != count * 2:
            raise Hold("nonce-index count disagrees with epoch history")
        orphan = db.execute("""SELECT COUNT(*) FROM nonce606 n
            LEFT JOIN epochs606 e ON e.ordinal=n.epoch
            WHERE e.ordinal IS NULL""").fetchone()[0]
        if orphan:
            raise Hold("orphaned nonce-index rows")
        if prior_index != pinned:
            raise Hold("external index highwater mismatch")
        return {"count": count, "tip": prior_index,
                "source_605_tip": prior_605, "predecessor": predecessor}

    def audit(self):
        with closing(sqlite3.connect(self.path, timeout=5)) as db:
            return self._audit(db, self.expected_tip)

    def admit(self, bundle, source_605_receipt, expected_previous_tip):
        if expected_previous_tip != self.expected_tip:
            raise Hold("stale external index predecessor")
        source_body = check(source_605_receipt, self.admission605_public)
        with closing(sqlite3.connect(self.path, timeout=5)) as db:
            db.execute("PRAGMA synchronous=FULL")
            db.execute("BEGIN IMMEDIATE")
            state = self._audit(db, self.expected_tip)
            ordinal = state["count"] + 1
            info = verify_epoch(bundle, self.trust, ordinal, state["predecessor"])
            if (source_body.get("protocol") != P605
                or source_body.get("ordinal") != ordinal
                or source_body.get("previous_admission_tip") != state["source_605_tip"]
                or source_body.get("previous_source_tip") != state["predecessor"]["source"]
                or source_body.get("source_tip") != info["source_tip"]
                or source_body.get("evidence_sha256") != sha(canon(bundle))
                or source_body.get("witness_a_tip") != info["a"]["witness_tip"]
                or source_body.get("witness_b_tip") != info["b"]["witness_tip"]
                or source_body.get("response_a_tip") != info["a"]["response_tip"]
                or source_body.get("response_b_tip") != info["b"]["response_tip"]):
                raise Hold("signed 605 receipt does not match original evidence")
            rows = self._rows(bundle, info, ordinal)
            for row in rows:
                try:
                    db.execute("INSERT INTO nonce606 VALUES(?,?,?,?,?,?,?,?)",
                        (row["nonce"], row["witness"], row["witness_ordinal"],
                         row["epoch"], row["query_hash"], row["response_tip"],
                         row["predecessor_transcript"], row["source_tip"]))
                except sqlite3.IntegrityError as exc:
                    raise Hold("global nonce replay or witness ordinal collision") from exc
            nonce_count, index_digest = self._index_digest(db, ordinal)
            if nonce_count != 2:
                raise Hold("incomplete dual-witness nonce admission")
            body = dict(
                protocol=PROTO, ordinal=ordinal,
                previous_index_tip=state["tip"],
                source_epoch_tip=sha(source_605_receipt),
                source_receipt_tip=sha(source_605_receipt),
                source_tip=info["source_tip"], nonce_index_digest=index_digest,
                nonce_count=nonce_count,
                witness_a_tip=info["a"]["witness_tip"],
                witness_b_tip=info["b"]["witness_tip"],
                response_a_tip=info["a"]["response_tip"],
                response_b_tip=info["b"]["response_tip"],
                enrollment_digest=self.trust["enrollment"],
                index_public=self.pk)
            receipt = sign(self.key, body)
            tip = sha(receipt)
            db.execute("INSERT INTO epochs606 VALUES(?,?,?,?,?,?,?,?,?)",
                (ordinal, state["tip"], tip, sha(source_605_receipt),
                 state["source_605_tip"], canon(bundle), canon(source_605_receipt),
                 index_digest, canon(receipt)))
            self.interrupt("before_commit")
            db.commit()
            self.expected_tip = tip
            return receipt

    def interrupt(self, stage):
        pass
