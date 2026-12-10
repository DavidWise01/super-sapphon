"""SAPPHON-655 signed reconciliation-highwater observation succession.

Every observation binds the exact currently audited 654 reconciliation tip,
an enrolled witness key, one-use challenge and prior signed observation.
This is a local CI model; it cannot certify external administrative custody.
"""
import base64,json,sqlite3
from pathlib import Path
from dual_highwater614 import H,Hold,raw,pub_bytes
from checkpoint619 import GENESIS
from enrollment_freshness648 import NONCE,HASH

DOMAIN="SAPPHON-655-reconciliation-highwater-succession-v1"
FIELDS={"domain","sequence","challenge","predecessor","reconciliation_tip",
        "reconciliation_sequence","witness_sha","admission_sha"}

def body(seq,challenge,prior,rec_tip,rec_seq,witness,adm_sha):
    if type(seq) is not int or seq<1 or type(rec_seq) is not int or rec_seq<1:
        raise Hold("655 sequence invalid")
    if not isinstance(challenge,str) or not NONCE.fullmatch(challenge):
        raise Hold("655 challenge invalid")
    if any(not isinstance(x,str) or not HASH.fullmatch(x) for x in (prior,rec_tip,adm_sha)):
        raise Hold("655 historical digest invalid")
    return {"domain":DOMAIN,"sequence":seq,"challenge":challenge,"predecessor":prior,
            "reconciliation_tip":rec_tip,"reconciliation_sequence":rec_seq,
            "witness_sha":H(pub_bytes(witness)),"admission_sha":adm_sha}

def sign_fixture(key,seq,challenge,prior,rec_tip,rec_seq,adm_sha):
    """Test-only local signer; NOT an independent witness enrollment."""
    b=body(seq,challenge,prior,rec_tip,rec_seq,key.public_key(),adm_sha)
    return {"body":b,"signature":base64.b64encode(key.sign(raw(b))).decode()}

def verify(record,public,expected):
    if not isinstance(record,dict) or set(record)!={"body","signature"} or record["body"]!=expected:
        raise Hold("655 signed observation ancestry mismatch")
    try:
        sig=base64.b64decode(record["signature"],validate=True)
        if len(sig)!=64:raise ValueError("invalid length")
        public.verify(sig,raw(expected))
    except Exception as exc:
        raise Hold("655 signed witness authentication failed") from exc
    return H(raw(record))

class Succession655:
    def __init__(self,path,reconciliation654,witness_public,admission_sha):
        if witness_public is None:raise Hold("655 out-of-band witness key required")
        if not isinstance(admission_sha,str) or not HASH.fullmatch(admission_sha):
            raise Hold("655 enrolled admission commitment required")
        self.path=Path(path);self.parent=reconciliation654;self.public=witness_public
        self.admission_sha=admission_sha
        if self.path.is_symlink() or self.path.resolve()==reconciliation654.path.resolve():
            raise Hold("655 unsafe succession journal")
        self.db=sqlite3.connect(str(path),isolation_level=None,timeout=10)
        try:
            self.db.execute("PRAGMA journal_mode=WAL")
            self.db.execute("PRAGMA synchronous=FULL")
            self.db.execute("""CREATE TABLE IF NOT EXISTS enrollment(
              id INTEGER PRIMARY KEY CHECK(id=1),
              parent TEXT NOT NULL,witness TEXT NOT NULL,admission TEXT NOT NULL)""")
            self.db.execute("""CREATE TABLE IF NOT EXISTS observations(
              sequence INTEGER PRIMARY KEY,challenge TEXT NOT NULL UNIQUE,
              predecessor TEXT NOT NULL,tip TEXT NOT NULL UNIQUE,
              original BLOB NOT NULL)""")
            enrolled=(str(reconciliation654.path.resolve()),H(pub_bytes(witness_public)),admission_sha)
            self.db.execute("BEGIN IMMEDIATE")
            saved=self.db.execute("SELECT parent,witness,admission FROM enrollment WHERE id=1").fetchone()
            if saved is None:self.db.execute("INSERT INTO enrollment VALUES(1,?,?,?)",enrolled)
            elif saved!=enrolled:raise Hold("655 enrolled witness substitution")
            self.db.execute("COMMIT")
        except BaseException:
            if self.db.in_transaction:self.db.execute("ROLLBACK")
            self.db.close()
            raise

    def close(self):self.db.close()

    def latest(self):
        rows=self.db.execute("SELECT sequence,challenge,predecessor,tip,original FROM observations ORDER BY sequence").fetchall()
        predecessor=GENESIS
        for seq,(n,challenge,prior,tip,original) in enumerate(rows,1):
            if n!=seq or prior!=predecessor:raise Hold("655 signed historical fork or gap")
            try:record=json.loads(original)
            except (ValueError,TypeError) as exc:raise Hold("655 historical receipt invalid") from exc
            if original!=raw(record):raise Hold("655 original signed bytes substituted")
            b=record.get("body") if isinstance(record,dict) else None
            if not isinstance(b,dict) or set(b)!=FIELDS or b["challenge"]!=challenge or b["predecessor"]!=prior or b["sequence"]!=n or b["admission_sha"]!=self.admission_sha:
                raise Hold("655 historical witness ancestry mismatch")
            expected=body(n,challenge,prior,b["reconciliation_tip"],
                          b["reconciliation_sequence"],self.public,self.admission_sha)
            if verify(record,self.public,expected)!=tip:
                raise Hold("655 retained signed highwater changed")
            predecessor=tip
        return len(rows),predecessor

    def append(self,challenge,record,retained_predecessor,
               trusted_reconciliation_tip,trusted_reconciliation_sequence):
        if not isinstance(trusted_reconciliation_tip,str) or not HASH.fullmatch(trusted_reconciliation_tip):
            raise Hold("655 externally retained reconciliation pin required")
        actual_sequence,actual_tip=self.parent.inspect()
        if (actual_sequence,actual_tip)!=(trusted_reconciliation_sequence,trusted_reconciliation_tip):
            raise Hold("655 reconciliation highwater rollback or competing branch")
        self.db.execute("BEGIN IMMEDIATE")
        try:
            seq,prior=self.latest()
            if prior!=retained_predecessor:
                raise Hold("655 retained predecessor rollback")
            expected=body(seq+1,challenge,prior,trusted_reconciliation_tip,
                          trusted_reconciliation_sequence,self.public,self.admission_sha)
            digest=verify(record,self.public,expected)
            if self.db.execute("SELECT 1 FROM observations WHERE challenge=?",(challenge,)).fetchone():
                raise Hold("655 durable challenge replay")
            self.db.execute("INSERT INTO observations VALUES(?,?,?,?,?)",
                            (seq+1,challenge,prior,digest,raw(record)))
            self.db.execute("COMMIT")
            return {"sequence":seq+1,"tip":digest,"independent_finality":"HOLD"}
        except BaseException:
            if self.db.in_transaction:self.db.execute("ROLLBACK")
            raise

    def recover(self,retained_sequence,retained_tip,trusted_reconciliation_tip):
        seq,tip=self.latest()
        rseq,rtip=self.parent.inspect()
        if seq!=retained_sequence or tip!=retained_tip or rtip!=trusted_reconciliation_tip or rseq<1:
            raise Hold("655 signed succession retained highwater mismatch")
        return {"sequence":seq,"tip":tip,"independent_finality":"HOLD"}
