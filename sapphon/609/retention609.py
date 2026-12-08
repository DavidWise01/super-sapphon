"""SAPPHON-609 — signed retention of original SAPPHON-607 ACK-loss evidence.

Append-only, locally held signed custody journal, with a caller-retained tip.
The original 607 receipt and the 608 documentary recovery response are never
reconstructed. An independent signer/key can be ENROLLED, but running separate
local SQLite databases does NOT demonstrate independent administration.
"""
import hashlib
import json
import sqlite3
from contextlib import closing
from pathlib import Path

from succession492 import ZERO, Hold, canonical, digest, certified, public, verify
from witness592 import _hex64
from recover608 import verify_recovery608, PROTO as P608

PROTO = "SAPPHON-609-signed-retained-acquisition-highwater-v1"


def verify_evidence609(original_query, recovery_probe, recovered,
                       acquisition_public, verifier_public, enrollment,
                       original_predecessor):
    """Require all original certificates under separately pinned trust roots."""
    if not all(_hex64(x) for x in (
            acquisition_public, verifier_public, enrollment, original_predecessor)):
        raise Hold("missing original custody enrollment/highwater")
    try:
        qb = original_query["body"]
        for field in ("source_598_tip", "source_605_tip", "source_606_tip"):
            if not _hex64(qb.get(field)):
                raise Hold("missing source highwater")
        tip = verify_recovery608(
            recovered, original_query, recovery_probe,
            acquisition_public, verifier_public, enrollment,
            original_predecessor, qb["source_598_tip"],
            qb["source_605_tip"], qb["source_606_tip"])
        probe_body = recovery_probe["body"]
        original = recovered["acquisition_receipt"]
        if (qb.get("previous_acquisition_tip") != original_predecessor
            or original["body"].get("previous_acquisition_tip") != original_predecessor
            or recovered.get("acquisition_tip") != tip
            or not _hex64(probe_body.get("nonce"))
            or not _hex64(qb.get("nonce"))):
            raise Hold("original acquisition successor does not follow predecessor")
        return {"acquisition_tip":tip,
                "original_nonce":qb["nonce"],
                "probe_nonce":probe_body["nonce"],
                "source_598_tip":qb["source_598_tip"],
                "source_605_tip":qb["source_605_tip"],
                "source_606_tip":qb["source_606_tip"]}
    except (KeyError, TypeError, ValueError) as exc:
        raise Hold("malformed original 607/608 evidence") from exc


class RetainedHighwater609:
    """A *separate* signed local 609 journal; caller retains final tip elsewhere."""
    def __init__(self, path, custodian_key, acquisition_public, verifier_public,
                 enrollment, expected_tip=ZERO, batch_size=128):
        if not all(_hex64(x) for x in (
                acquisition_public, verifier_public, enrollment, expected_tip)):
            raise Hold("missing registered keys or external custody highwater")
        if type(batch_size) is not int or not 1 <= batch_size <= 4096:
            raise Hold("invalid bounded history batch")
        self.path = Path(path)
        self.key = custodian_key
        self.pk = public(custodian_key)
        if self.pk == acquisition_public or self.pk == verifier_public:
            raise Hold("custodian signer must use separate enrolled key")
        self.acquisition_public = acquisition_public
        self.verifier_public = verifier_public
        self.enrollment = enrollment
        self.expected_tip = expected_tip
        self.batch_size = batch_size
        with closing(sqlite3.connect(self.path, timeout=5)) as db:
            db.execute("PRAGMA synchronous=FULL")
            db.execute("""CREATE TABLE IF NOT EXISTS retained609(
                ordinal INTEGER PRIMARY KEY,
                previous TEXT NOT NULL,
                tip TEXT NOT NULL UNIQUE,
                original_acquisition_tip TEXT NOT NULL UNIQUE,
                original_predecessor TEXT NOT NULL,
                original_nonce TEXT NOT NULL UNIQUE,
                recovery_probe_nonce TEXT NOT NULL UNIQUE,
                original_query BLOB NOT NULL,
                recovery_probe BLOB NOT NULL,
                recovered BLOB NOT NULL,
                receipt BLOB NOT NULL)""")
            db.commit()
        self.audit()

    def _audit(self, db, expected):
        cursor = db.execute("""SELECT ordinal,previous,tip,original_acquisition_tip,
            original_predecessor,original_nonce,recovery_probe_nonce,
            original_query,recovery_probe,recovered,receipt
            FROM retained609 ORDER BY ordinal""")
        previous = ZERO
        last_original = ZERO
        count = 0
        while True:
            batch = cursor.fetchmany(self.batch_size)
            if not batch:
                break
            for row in batch:
                (ordinal, predecessor, tip, original_tip, original_prior,
                 nonce, probe_nonce, raw_query, raw_probe, raw_result, raw_receipt) = row
                try:
                    query = json.loads(raw_query)
                    probe = json.loads(raw_probe)
                    recovered = json.loads(raw_result)
                    receipt = json.loads(raw_receipt)
                    if (canonical(query) != raw_query
                        or canonical(probe) != raw_probe
                        or canonical(recovered) != raw_result
                        or canonical(receipt) != raw_receipt):
                        raise Hold("original custody bytes altered")
                    info = verify_evidence609(
                        query, probe, recovered, self.acquisition_public,
                        self.verifier_public, self.enrollment, last_original)
                    body = receipt["body"]
                    expected_body = dict(
                        protocol=PROTO, ordinal=count + 1,
                        previous_custody_tip=previous,
                        original_predecessor_tip=last_original,
                        original_acquisition_tip=info["acquisition_tip"],
                        original_nonce=info["original_nonce"],
                        recovery_probe_nonce=info["probe_nonce"],
                        original_query_hash=digest(query),
                        recovery_probe_hash=digest(probe),
                        exact_original_receipt_sha256=digest(recovered["acquisition_receipt"]),
                        exact_recovery_envelope_sha256=digest(recovered["recovery_envelope"]),
                        retained_evidence_sha256=hashlib.sha256(raw_result).hexdigest(),
                        source_598_tip=info["source_598_tip"],
                        source_605_tip=info["source_605_tip"],
                        source_606_tip=info["source_606_tip"],
                        enrollment_digest=self.enrollment,
                        custodian_public=self.pk)
                    if (ordinal != count + 1 or predecessor != previous
                        or original_prior != last_original
                        or original_tip != info["acquisition_tip"]
                        or nonce != info["original_nonce"]
                        or probe_nonce != info["probe_nonce"]
                        or body != expected_body
                        or not verify(self.pk, body, receipt["signature"])
                        or tip != digest(receipt)):
                        raise Hold("signed retained custody history altered")
                    previous = tip
                    last_original = original_tip
                    count += 1
                except (KeyError, ValueError, TypeError) as exc:
                    raise Hold("malformed retained custody entry") from exc
        if previous != expected:
            raise Hold("externally retained custody highwater mismatch")
        return {"count":count,"tip":previous,"last_original":last_original}

    def audit(self):
        with closing(sqlite3.connect(self.path,timeout=5)) as db:
            return self._audit(db,self.expected_tip)

    def retain(self, original_query, recovery_probe, recovered,
               expected_custody_tip, expected_original_predecessor):
        if expected_custody_tip != self.expected_tip:
            raise Hold("stale external custody highwater")
        if not _hex64(expected_original_predecessor):
            raise Hold("invalid retained original predecessor")
        with closing(sqlite3.connect(self.path,timeout=5)) as db:
            db.execute("PRAGMA synchronous=FULL")
            db.execute("BEGIN IMMEDIATE")
            state = self._audit(db,self.expected_tip)
            if state["last_original"] != expected_original_predecessor:
                raise Hold("original 607 predecessor fork / rollback")
            info = verify_evidence609(
                original_query, recovery_probe, recovered,
                self.acquisition_public,self.verifier_public,self.enrollment,
                expected_original_predecessor)
            ordinal = state["count"]+1
            body = dict(
                protocol=PROTO,ordinal=ordinal,
                previous_custody_tip=state["tip"],
                original_predecessor_tip=expected_original_predecessor,
                original_acquisition_tip=info["acquisition_tip"],
                original_nonce=info["original_nonce"],
                recovery_probe_nonce=info["probe_nonce"],
                original_query_hash=digest(original_query),
                recovery_probe_hash=digest(recovery_probe),
                exact_original_receipt_sha256=digest(recovered["acquisition_receipt"]),
                exact_recovery_envelope_sha256=digest(recovered["recovery_envelope"]),
                retained_evidence_sha256=hashlib.sha256(canonical(recovered)).hexdigest(),
                source_598_tip=info["source_598_tip"],
                source_605_tip=info["source_605_tip"],
                source_606_tip=info["source_606_tip"],
                enrollment_digest=self.enrollment,custodian_public=self.pk)
            receipt = certified(self.key,body)
            tip = digest(receipt)
            try:
                db.execute("INSERT INTO retained609 VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                    (ordinal,state["tip"],tip,info["acquisition_tip"],
                     expected_original_predecessor,info["original_nonce"],
                     info["probe_nonce"],canonical(original_query),
                     canonical(recovery_probe),canonical(recovered),canonical(receipt)))
            except sqlite3.IntegrityError as exc:
                raise Hold("duplicate original or recovery nonce/receipt") from exc
            self.interrupt("before_commit")
            db.commit()
            self.expected_tip = tip
            return receipt

    def interrupt(self,stage):
        pass


def verify_custody609(receipt, custody_public, expected_prior_custody_tip,
                      expected_prior_original_tip, original_query, recovery_probe,
                      recovered, acquisition_public, verifier_public, enrollment):
    """Documentary verification; cannot itself prove offsite retention."""
    info = verify_evidence609(original_query, recovery_probe, recovered,
                              acquisition_public,verifier_public,enrollment,
                              expected_prior_original_tip)
    try:
        b=receipt["body"]
        if (b.get("protocol") != PROTO or not isinstance(b.get("ordinal"),int)
            or b["ordinal"] < 1
            or b.get("previous_custody_tip") != expected_prior_custody_tip
            or b.get("original_predecessor_tip") != expected_prior_original_tip
            or b.get("original_acquisition_tip") != info["acquisition_tip"]
            or b.get("original_nonce") != info["original_nonce"]
            or b.get("recovery_probe_nonce") != info["probe_nonce"]
            or b.get("original_query_hash") != digest(original_query)
            or b.get("recovery_probe_hash") != digest(recovery_probe)
            or b.get("exact_original_receipt_sha256") != digest(recovered["acquisition_receipt"])
            or b.get("exact_recovery_envelope_sha256") != digest(recovered["recovery_envelope"])
            or b.get("retained_evidence_sha256") != hashlib.sha256(canonical(recovered)).hexdigest()
            or b.get("source_598_tip") != info["source_598_tip"]
            or b.get("source_605_tip") != info["source_605_tip"]
            or b.get("source_606_tip") != info["source_606_tip"]
            or b.get("enrollment_digest") != enrollment
            or b.get("custodian_public") != custody_public
            or not verify(custody_public,b,receipt["signature"])):
            raise Hold("signed custody admission not authentic")
        return digest(receipt)
    except (KeyError, TypeError, ValueError) as exc:
        raise Hold("malformed retained signed custody receipt") from exc
