"""SAPPHON-607: read-only acquisition of original keeper plus 605/606 highwaters.

The 598 keeper DB and 606 index DB are opened read-only. Their own auditors
must both pass against caller-retained tips. Exact original 598 receipt bytes
must match the source embedded in the latest 606 epoch. A separate local
acquisition journal stores a signed receipt; this does not prove remote or
independently administered custody.
"""
import hashlib
import json
import sqlite3
from contextlib import closing
from pathlib import Path

from succession492 import Hold, ZERO, canonical, digest, certified, verify
from witness592 import _hex64
from accept598 import ExternalAcceptance598, PROTO as P598
from nonce_index606 import BoundedNonceIndex606, PROTO as P606

PROTO = "SAPPHON-607-authenticated-original-keeper-acquisition-v1"


class OriginalKeeperAcquisition607:
    def __init__(self, path, acquisition_key, verifier_public, enrollment_digest,
                 expected_acquisition_tip=ZERO, batch_size=128):
        if not all(_hex64(v) for v in
                   (verifier_public, enrollment_digest, expected_acquisition_tip)):
            raise Hold("missing acquisition enrollment or retained highwater")
        if type(batch_size) is not int or not 1 <= batch_size <= 4096:
            raise Hold("invalid bounded acquisition batch")
        self.path=Path(path)
        self.key=acquisition_key
        self.pk=self._public_key()
        self.verifier_public=verifier_public
        self.enrollment=enrollment_digest
        self.expected_tip=expected_acquisition_tip
        self.batch_size=batch_size
        with closing(sqlite3.connect(self.path,timeout=5)) as db:
            db.execute("PRAGMA synchronous=FULL")
            db.execute("""CREATE TABLE IF NOT EXISTS acquisition607(
                ordinal INTEGER PRIMARY KEY,
                previous TEXT NOT NULL,
                tip TEXT NOT NULL UNIQUE,
                nonce TEXT NOT NULL UNIQUE,
                query_hash TEXT NOT NULL UNIQUE,
                source_tip TEXT NOT NULL,
                source_605_tip TEXT NOT NULL,
                source_606_tip TEXT NOT NULL,
                exact_source BLOB NOT NULL,
                exact_605_receipt BLOB NOT NULL,
                exact_606_receipt BLOB NOT NULL,
                receipt BLOB NOT NULL)""")
            db.commit()
        self.audit()

    def _audit(self,db,pinned):
        cursor=db.execute("""SELECT ordinal,previous,tip,nonce,query_hash,
            source_tip,source_605_tip,source_606_tip,exact_source,
            exact_605_receipt,exact_606_receipt,receipt
            FROM acquisition607 ORDER BY ordinal""")
        prior=ZERO
        count=0
        while True:
            rows=cursor.fetchmany(self.batch_size)
            if not rows: break
            for row in rows:
                (ordinal,previous,tip,nonce,query_hash,source_tip,tip605,tip606,
                 raw_source,raw605,raw606,raw_receipt)=row
                try:
                    source=json.loads(raw_source)
                    r605=json.loads(raw605)
                    r606=json.loads(raw606)
                    receipt=json.loads(raw_receipt)
                    body=receipt["body"]
                    expected=dict(protocol=PROTO,ordinal=count+1,
                        previous_acquisition_tip=prior,nonce=nonce,
                        query_hash=query_hash,source_tip=source_tip,
                        source_605_tip=tip605,source_606_tip=tip606,
                        exact_source_sha256=hashlib.sha256(raw_source).hexdigest(),
                        exact_605_sha256=hashlib.sha256(raw605).hexdigest(),
                        exact_606_sha256=hashlib.sha256(raw606).hexdigest(),
                        enrollment_digest=self.enrollment,
                        acquisition_public=self.pk)
                    if (ordinal!=count+1 or previous!=prior or not _hex64(tip)
                        or not _hex64(nonce) or not _hex64(query_hash)
                        or digest(source)!=source_tip or digest(r605)!=tip605
                        or digest(r606)!=tip606
                        or canonical(source)!=raw_source
                        or canonical(r605)!=raw605 or canonical(r606)!=raw606
                        or canonical(receipt)!=raw_receipt or body!=expected
                        or not verify(self._public_key(),body,receipt["signature"])
                        or digest(receipt)!=tip):
                        raise Hold("altered signed original-source acquisition")
                    prior=tip
                    count+=1
                except (KeyError,TypeError,ValueError) as exc:
                    raise Hold("malformed acquisition history") from exc
        if prior!=pinned:
            raise Hold("external acquisition highwater differs")
        return {"count":count,"tip":prior}

    def _public_key(self):
        from cryptography.hazmat.primitives import serialization
        return self.key.public_key().public_bytes(
            serialization.Encoding.Raw,serialization.PublicFormat.Raw).hex()

    def audit(self):
        with closing(sqlite3.connect(self.path,timeout=5)) as db:
            return self._audit(db,self.expected_tip)

    @staticmethod
    def _read_source(source_path, keeper_public, adopter_public,
                     verifier_public, enrollment, expected_598_tip):
        uri=Path(source_path).resolve().as_uri()+"?mode=ro"
        with closing(sqlite3.connect(uri,uri=True,timeout=5)) as db:
            db.execute("BEGIN")
            checker=object.__new__(ExternalAcceptance598)
            checker.pk=keeper_public
            checker.adopter_public=adopter_public
            checker.verifier_public=verifier_public
            checker.enrollment_digest=enrollment
            checker.expected_tip=expected_598_tip
            state=ExternalAcceptance598._audit(checker,db)
            row=db.execute("SELECT receipt FROM accepted598 ORDER BY ordinal DESC LIMIT 1").fetchone()
            if row is None or not state["count"]:
                raise Hold("original keeper has no accepted source record")
            raw=row[0]
            original=json.loads(raw)
            if canonical(original)!=raw or digest(original)!=expected_598_tip:
                raise Hold("original keeper head bytes or digest mismatch")
            db.rollback()
            return original,raw,state

    @staticmethod
    def _read_index(index_path, index_public, admission605_public,
                    trust, expected_606_tip, expected_605_tip, batch_size):
        uri=Path(index_path).resolve().as_uri()+"?mode=ro"
        with closing(sqlite3.connect(uri,uri=True,timeout=5)) as db:
            db.execute("BEGIN")
            auditor=object.__new__(BoundedNonceIndex606)
            auditor.pk=index_public
            auditor.trust=dict(trust)
            auditor.admission605_public=admission605_public
            auditor.batch_size=batch_size
            state=BoundedNonceIndex606._audit(auditor,db,expected_606_tip)
            if state["source_605_tip"]!=expected_605_tip:
                raise Hold("605 source highwater not equal to external pin")
            row=db.execute("""SELECT evidence,source_receipt,receipt
                FROM epochs606 ORDER BY ordinal DESC LIMIT 1""").fetchone()
            if row is None:
                raise Hold("606 index has no admitted source epoch")
            raw_bundle,raw605,raw606=row
            bundle=json.loads(raw_bundle)
            r605=json.loads(raw605)
            r606=json.loads(raw606)
            if (canonical(bundle)!=raw_bundle or canonical(r605)!=raw605
                or canonical(r606)!=raw606 or digest(r605)!=expected_605_tip
                or digest(r606)!=expected_606_tip):
                raise Hold("605/606 exact checkpoint byte mismatch")
            db.rollback()
            return bundle["source"],raw_bundle,r605,raw605,r606,raw606,state

    def acquire(self,query,source_path,index_path,trust,
                keeper_public,adopter_public,admission605_public,index_public,
                expected_598_tip,expected_605_tip,expected_606_tip,
                expected_acquisition_tip):
        """Verify source + index snapshots, then atomically retain signed receipt."""
        if expected_acquisition_tip!=self.expected_tip:
            raise Hold("stale externally retained acquisition predecessor")
        roots=(keeper_public,adopter_public,admission605_public,index_public,
               expected_598_tip,expected_605_tip,expected_606_tip)
        if not all(_hex64(v) for v in roots):
            raise Hold("missing source or index enrollment")
        try:
            q=query["body"]
            if (q.get("protocol")!=PROTO or q.get("operation")!="acquire"
                or not _hex64(q.get("nonce"))
                or q.get("source_598_tip")!=expected_598_tip
                or q.get("source_605_tip")!=expected_605_tip
                or q.get("source_606_tip")!=expected_606_tip
                or q.get("previous_acquisition_tip")!=self.expected_tip
                or q.get("enrollment_digest")!=self.enrollment
                or not verify(self.verifier_public,q,query["signature"])):
                raise Hold("unauthenticated keeper acquisition request")
        except (KeyError,TypeError,ValueError) as exc:
            raise Hold("malformed keeper acquisition query") from exc

        original,raw_source,source_state=self._read_source(
            source_path,keeper_public,adopter_public,self.verifier_public,
            self.enrollment,expected_598_tip)
        indexed_source,raw_bundle,r605,raw605,r606,raw606,index_state=self._read_index(
            index_path,index_public,admission605_public,trust,
            expected_606_tip,expected_605_tip,self.batch_size)
        if canonical(indexed_source)!=raw_source or indexed_source!=original:
            raise Hold("live 598 keeper bytes differ from 606 source ancestry")
        source_tip=digest(original)
        receipt_body=dict(protocol=PROTO,ordinal=self.audit()["count"]+1,
            previous_acquisition_tip=self.expected_tip,nonce=q["nonce"],
            query_hash=digest(query),source_tip=source_tip,
            source_605_tip=expected_605_tip,source_606_tip=expected_606_tip,
            exact_source_sha256=hashlib.sha256(raw_source).hexdigest(),
            exact_605_sha256=hashlib.sha256(raw605).hexdigest(),
            exact_606_sha256=hashlib.sha256(raw606).hexdigest(),
            enrollment_digest=self.enrollment,acquisition_public=self._public_key())
        receipt=certified(self.key,receipt_body)
        tip=digest(receipt)
        with closing(sqlite3.connect(self.path,timeout=5)) as db:
            db.execute("PRAGMA synchronous=FULL")
            db.execute("BEGIN IMMEDIATE")
            state=self._audit(db,self.expected_tip)
            if state["count"]+1!=receipt_body["ordinal"]:
                raise Hold("acquisition predecessor changed during read")
            try:
                db.execute("INSERT INTO acquisition607 VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
                    (state["count"]+1,state["tip"],tip,q["nonce"],digest(query),
                     source_tip,expected_605_tip,expected_606_tip,
                     raw_source,raw605,raw606,canonical(receipt)))
            except sqlite3.IntegrityError as exc:
                raise Hold("acquisition nonce or source highwater replay") from exc
            self.interrupt("before_acquisition_commit")
            db.commit()
            self.expected_tip=tip
        return {"original_source":original,"source_605_receipt":r605,
                "source_606_receipt":r606,"acquisition_receipt":receipt,
                "acquisition_tip":tip}

    def interrupt(self,stage):
        pass


def verify_acquisition607(result,acquisition_public,verifier_public,query,
                          source_598_tip,source_605_tip,source_606_tip,
                          previous_acquisition_tip,enrollment):
    try:
        cert=result["acquisition_receipt"]
        body=cert["body"]
        expected=dict(protocol=PROTO,ordinal=body["ordinal"],
            previous_acquisition_tip=previous_acquisition_tip,
            nonce=query["body"]["nonce"],query_hash=digest(query),
            source_tip=source_598_tip,source_605_tip=source_605_tip,
            source_606_tip=source_606_tip,
            exact_source_sha256=hashlib.sha256(canonical(result["original_source"])).hexdigest(),
            exact_605_sha256=hashlib.sha256(canonical(result["source_605_receipt"])).hexdigest(),
            exact_606_sha256=hashlib.sha256(canonical(result["source_606_receipt"])).hexdigest(),
            enrollment_digest=enrollment,acquisition_public=acquisition_public)
        if (not verify(verifier_public,query["body"],query["signature"])
            or query["body"].get("protocol")!=PROTO
            or query["body"].get("operation")!="acquire"
            or query["body"].get("source_598_tip")!=source_598_tip
            or query["body"].get("source_605_tip")!=source_605_tip
            or query["body"].get("source_606_tip")!=source_606_tip
            or query["body"].get("enrollment_digest")!=enrollment
            or body!=expected
            or digest(result["original_source"])!=source_598_tip
            or digest(result["source_605_receipt"])!=source_605_tip
            or digest(result["source_606_receipt"])!=source_606_tip
            or not verify(acquisition_public,body,cert["signature"])
            or digest(cert)!=result["acquisition_tip"]):
            raise Hold("acquisition receipt does not bind original source/checkpoints")
        return result["acquisition_tip"]
    except (KeyError,TypeError,ValueError) as exc:
        raise Hold("malformed signed original acquisition") from exc
