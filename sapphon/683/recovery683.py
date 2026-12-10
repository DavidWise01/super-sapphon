"""SAPPHON-682 — durable one-use acknowledgments of signed retained anchors.

Locally pinned trust inputs are not an independent external custodian.
"""
import os,re,sqlite3
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.exceptions import InvalidSignature
import base64
from dual_highwater614 import H,Hold,raw,hex64
from anchor681 import verify as verify681
from checkpoint676 import GENESIS

DOMAIN="SAPPHON-682-one-use-anchor-acknowledgment-v1"
NONCE=re.compile(r"[A-Za-z0-9_-]{16,128}")

def signed_ack(anchor_request,nonce,previous,sequence,signer):
    if not isinstance(nonce,str) or not NONCE.fullmatch(nonce):raise Hold("682 malformed nonce")
    hex64(previous)
    body={"domain":DOMAIN,"nonce":nonce,"predecessor":previous,
          "sequence":sequence,"anchor_sha":anchor_request["trusted_anchor_sha"],
          "highwater":anchor_request["recovery"]["expected_tip"]}
    return {"body":body,"signature":base64.b64encode(signer.sign(raw(body))).decode()}

class AnchorRecovery683:
    def __init__(self,path):
        self.path=Path(path)
        if self.path.is_symlink():raise Hold("682 unsafe journal symlink")
        self.db=sqlite3.connect(str(path),isolation_level=None,timeout=10)
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA synchronous=FULL")
        self.db.execute("""CREATE TABLE IF NOT EXISTS receipts(
          sequence INTEGER PRIMARY KEY,nonce TEXT UNIQUE NOT NULL,
          predecessor TEXT NOT NULL,anchor_sha TEXT UNIQUE NOT NULL,
          highwater TEXT UNIQUE NOT NULL,signature BLOB NOT NULL,
          ack_public BLOB NOT NULL,tip TEXT UNIQUE NOT NULL)""")
    def close(self):self.db.close()
    def audit(self,expected_tip=None):
        rows=self.db.execute("""SELECT sequence,nonce,predecessor,anchor_sha,
             highwater,signature,ack_public,tip FROM receipts ORDER BY sequence""").fetchall()
        previous=GENESIS
        for i,(seq,nonce,pred,anchor,highwater,sig,key,tip) in enumerate(rows,1):
            if seq!=i or pred!=previous or not isinstance(nonce,str) or not NONCE.fullmatch(nonce):
                raise Hold("682 retained sequence or predecessor altered")
            for x in (pred,anchor,highwater,tip):hex64(x)
            body={"domain":DOMAIN,"nonce":nonce,"predecessor":pred,
                  "sequence":seq,"anchor_sha":anchor,"highwater":highwater}
            try:Ed25519PublicKey.from_public_bytes(key).verify(sig,raw(body))
            except (InvalidSignature,ValueError,TypeError) as exc:
                raise Hold("682 retained acknowledgment signature altered") from exc
            calculated=H(raw({"body":body,"signature":base64.b64encode(sig).decode(),
                              "ack_public":base64.b64encode(key).decode()}))
            if calculated!=tip:raise Hold("682 retained acknowledgment commitment altered")
            previous=tip
        if expected_tip is not None and previous!=hex64(expected_tip):
            raise Hold("682 trusted highwater rollback")
        return {"count":len(rows),"tip":previous}
    def admit(self,anchor_request,ack,trusted_ack_public,expected_tip,interrupt=None):
        if not isinstance(ack,dict) or set(ack)!={"body","signature"}:
            raise Hold("682 invalid acknowledgment")
        body=ack["body"]
        if not isinstance(body,dict) or set(body)!={"domain","nonce","predecessor","sequence","anchor_sha","highwater"}:
            raise Hold("682 malformed acknowledgment body")
        nonce=body["nonce"]
        if body["domain"]!=DOMAIN or not isinstance(nonce,str) or not NONCE.fullmatch(nonce):
            raise Hold("682 malformed challenge")
        if type(body["sequence"]) is not int or body["sequence"]<1:raise Hold("682 invalid sequence")
        for x in ("predecessor","anchor_sha","highwater"):hex64(body[x])
        if not isinstance(trusted_ack_public,bytes) or len(trusted_ack_public)!=32:
            raise Hold("682 trusted acknowledgment key missing")
        signature=base64.b64decode(ack["signature"],validate=True)
        try:Ed25519PublicKey.from_public_bytes(trusted_ack_public).verify(signature,raw(body))
        except (InvalidSignature,ValueError) as exc:raise Hold("682 acknowledgment signature invalid") from exc
        anchored=verify681(anchor_request)
        if anchored["anchor_sha"]!=body["anchor_sha"] or anchored["tip"]!=body["highwater"]:
            raise Hold("682 acknowledgment not bound to signed anchor")
        self.db.execute("BEGIN IMMEDIATE")
        try:
            current=self.audit(expected_tip)
            if self.db.execute("SELECT 1 FROM receipts WHERE nonce=?",(nonce,)).fetchone():
                raise Hold("682 one-use acknowledgment replay")
            if self.db.execute("SELECT 1 FROM receipts WHERE anchor_sha=?",(body["anchor_sha"],)).fetchone():
                raise Hold("682 signed anchor already acknowledged")
            if body["sequence"]!=current["count"]+1:
                raise Hold("682 stale or skipped acknowledgment sequence")
            if body["predecessor"]!=current["tip"]:
                raise Hold("682 competing predecessor rejected")
            tip=H(raw({"body":body,"signature":ack["signature"],
                       "ack_public":base64.b64encode(trusted_ack_public).decode()}))
            self.db.execute("INSERT INTO receipts VALUES(?,?,?,?,?,?,?,?)",
                (body["sequence"],nonce,body["predecessor"],body["anchor_sha"],
                 body["highwater"],signature,trusted_ack_public,tip))
            if interrupt=="before_commit" and os.environ.get("SAPPHON683_CI_EXIT")=="1":
                os._exit(83)
            self.db.execute("COMMIT")
            if interrupt=="after_commit" and os.environ.get("SAPPHON683_CI_EXIT")=="1":
                os._exit(84)
            return {"status":"ONE_USE_SIGNED_ANCHOR_ACK","sequence":body["sequence"],
                    "tip":tip,"independent_finality":"HOLD"}
        except BaseException:
            if self.db.in_transaction:self.db.execute("ROLLBACK")
            raise

    def recover(self,nonce,expected_tip,anchor_sha,highwater,signature,trusted_ack_public):
        """Exact signed-acknowledgment readback without second admission."""
        for value in (expected_tip,anchor_sha,highwater):hex64(value)
        if not isinstance(signature,bytes) or not isinstance(trusted_ack_public,bytes):
            raise Hold("683 signed bytes and enrolled key required")
        self.db.execute("BEGIN IMMEDIATE")
        try:
            current=self.audit(expected_tip)
            row=self.db.execute("""SELECT sequence,nonce,predecessor,anchor_sha,
                highwater,signature,ack_public,tip FROM receipts WHERE nonce=?""",
                (nonce,)).fetchone()
            if row is None or (row[3],row[4],row[5],row[6],row[7])!=(
                anchor_sha,highwater,signature,trusted_ack_public,expected_tip):
                raise Hold("683 exact committed acknowledgment absent or mismatch")
            self.db.execute("COMMIT")
            return {"status":"EXACT_SIGNED_ACK_READBACK","sequence":row[0],
                    "tip":row[7],"anchor_sha":row[3],"highwater":row[4],
                    "signature":row[5],"independent_finality":"HOLD"}
        except BaseException:
            if self.db.in_transaction:self.db.execute("ROLLBACK")
            raise
