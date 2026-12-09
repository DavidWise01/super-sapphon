"""SAPPHON-624 — retained signed frozen-ack highwater and exact readback.

A separate local checkpoint signer authenticates the original SAPPHON-623
export and links successive signed acknowledgment tips. Caller provides a
trusted current checkpoint digest; the source-owned journal, export, and
checkpoint store are NOT independent in this CI qualification. No remote
custody or distributed atomic finality is asserted.
"""
import base64
import json
import os
import re
from pathlib import Path

from dual_highwater614 import H,Hold,raw,pub_bytes
from checkpoint619 import GENESIS,sha64
from recovery_consumption622 import verify_ack
from frozen_ack623 import ack_path

PROTO="SAPPHON-624-ack-highwater-v1"

def checkpoint_path(folder,identity,ordinal):
    if not isinstance(identity,str) or re.fullmatch(r"[A-Za-z0-9_-]{8,64}",identity) is None:
        raise Hold("bad witness identity")
    if type(ordinal) is not int or ordinal<1:raise Hold("bad checkpoint ordinal")
    return Path(folder)/f"{identity}.{ordinal:012d}.checkpoint.json"

def exact_ack(folder,ordinal,server_public,client_public,seal_identity,
              previous_ack=GENESIS,expected_sha=None):
    p=ack_path(folder,ordinal)
    if p.is_symlink() or not p.is_file():raise Hold("original acknowledgment export missing")
    data=p.read_bytes()
    if len(data)>8192:raise Hold("oversize acknowledgment")
    try:record=json.loads(data)
    except (ValueError,UnicodeError) as e:raise Hold("invalid original acknowledgment") from e
    if data!=raw(record)+b"\n":raise Hold("noncanonical acknowledgment")
    digest=verify_ack(record,server_public,client_public,seal_identity,
                      expected_seq=ordinal,expected_previous=sha64(previous_ack))
    if expected_sha is not None and digest!=sha64(expected_sha):
        raise Hold("exported acknowledgment differs from retained original tip")
    return record,data,digest

def verify_checkpoint(cp,public,identity,ordinal,ack_digest,prior_checkpoint,
                      prior_ack):
    fields={"protocol","identity","key_sha256","ordinal","ack_sha256",
            "previous_ack_sha256","previous_checkpoint"}
    if not isinstance(cp,dict) or set(cp)!={"body","signature"}:
        raise Hold("invalid highwater envelope")
    b=cp["body"]
    if not isinstance(b,dict) or set(b)!=fields:raise Hold("bad highwater body")
    if b["protocol"]!=PROTO or b["identity"]!=identity or b["key_sha256"]!=H(pub_bytes(public)):
        raise Hold("highwater enrollment substituted")
    if type(b["ordinal"]) is not int or b["ordinal"]!=ordinal:
        raise Hold("highwater ordinal changed")
    if b["ack_sha256"]!=sha64(ack_digest) or b["previous_checkpoint"]!=sha64(prior_checkpoint) or b["previous_ack_sha256"]!=sha64(prior_ack):
        raise Hold("highwater ancestry or original receipt differs")
    try:
        sig=base64.b64decode(cp["signature"],validate=True)
        if len(sig)!=64:raise ValueError("invalid signature size")
        public.verify(sig,raw(b))
    except Exception as e:raise Hold("highwater signature invalid") from e
    return H(raw(cp))

def read_checkpoint(folder,identity,ordinal,public,ack_digest,prior_checkpoint,
                    prior_ack):
    p=checkpoint_path(folder,identity,ordinal)
    if p.is_symlink() or not p.is_file():raise Hold("retained checkpoint missing")
    content=p.read_bytes()
    if len(content)>8192:raise Hold("oversized checkpoint")
    try:record=json.loads(content)
    except (ValueError,UnicodeError) as e:raise Hold("checkpoint malformed") from e
    if content!=raw(record)+b"\n":raise Hold("noncanonical checkpoint")
    return record,verify_checkpoint(record,public,identity,ordinal,ack_digest,
                                    prior_checkpoint,prior_ack)

def sync_dir(folder):
    fd=os.open(folder,os.O_RDONLY|os.O_DIRECTORY)
    try:os.fsync(fd)
    finally:os.close(fd)

class AckHighwater624:
    def __init__(self,folder,identity,signer,original_folder,
                 original_server_public,original_client_public,seal_identity):
        self.folder=Path(folder)
        if not self.folder.is_dir() or self.folder.is_symlink():
            raise Hold("unsafe retained checkpoint folder")
        checkpoint_path(folder,identity,1)
        self.id=identity;self.key=signer;self.public=signer.public_key()
        self.original_folder=Path(original_folder)
        self.server=original_server_public
        self.client=original_client_public
        self.seal_identity=seal_identity
        if pub_bytes(self.public) in (pub_bytes(self.server),pub_bytes(self.client)):
            raise Hold("checkpoint signer not distinct")

    def issue(self,ordinal,previous_checkpoint=None,previous_ack=None):
        prior_cp=GENESIS if previous_checkpoint is None else sha64(previous_checkpoint)
        prior_ack=GENESIS if previous_ack is None else sha64(previous_ack)
        if ordinal==1 and (previous_checkpoint is not None or previous_ack is not None):
            raise Hold("genesis requires empty ancestry")
        if ordinal>1:
            if previous_checkpoint is None or previous_ack is None:
                raise Hold("trusted predecessor pins required")
            # Prior checkpoint itself must be authentic, not merely hash-equal.
            path=checkpoint_path(self.folder,self.id,ordinal-1)
            if path.is_symlink() or not path.is_file():raise Hold("prior checkpoint absent")
            rawprior=path.read_bytes()
            try:prior_record=json.loads(rawprior)
            except ValueError as e:raise Hold("prior checkpoint malformed") from e
            if rawprior!=raw(prior_record)+b"\n" or H(raw(prior_record))!=prior_cp:
                raise Hold("trusted checkpoint predecessor differs")
            b=prior_record.get("body",{})
            if b.get("protocol")!=PROTO or b.get("ordinal")!=ordinal-1 or b.get("identity")!=self.id or b.get("key_sha256")!=H(pub_bytes(self.public)) or b.get("ack_sha256")!=prior_ack:
                raise Hold("prior checkpoint identity or ack altered")
            try:
                sig=base64.b64decode(prior_record["signature"],validate=True)
                self.public.verify(sig,raw(b))
            except Exception as e:raise Hold("prior checkpoint signature invalid") from e
        rec,data,digest=exact_ack(self.original_folder,ordinal,self.server,
                                   self.client,self.seal_identity,prior_ack)
        target=checkpoint_path(self.folder,self.id,ordinal)
        if target.exists() or target.is_symlink():raise Hold("existing checkpoint ordinal")
        body={"protocol":PROTO,"identity":self.id,"key_sha256":H(pub_bytes(self.public)),
              "ordinal":ordinal,"ack_sha256":digest,"previous_ack_sha256":prior_ack,
              "previous_checkpoint":prior_cp}
        cp={"body":body,"signature":base64.b64encode(self.key.sign(raw(body))).decode()}
        tip=verify_checkpoint(cp,self.public,self.id,ordinal,digest,prior_cp,prior_ack)
        stage=self.folder/f".{target.name}.stage"
        if stage.exists() or stage.is_symlink():raise Hold("unresolved checkpoint stage")
        fd=os.open(stage,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o444)
        with os.fdopen(fd,"wb") as f:
            f.write(raw(cp)+b"\n");f.flush();os.fsync(f.fileno())
        sync_dir(self.folder)
        try:os.link(stage,target,follow_symlinks=False)
        except FileExistsError as e:raise Hold("racing checkpoint publication") from e
        sync_dir(self.folder)
        if target.read_bytes()!=raw(cp)+b"\n":raise Hold("published checkpoint differs")
        stage.unlink();sync_dir(self.folder)
        return {"ordinal":ordinal,"tip":tip,"ack_sha256":digest,"status":"SIGNED_LOCAL_HIGHWATER"}

    def audit(self,ordinal,trusted_current,previous_checkpoint=None,
              previous_ack=None,original_journal=None):
        trusted=sha64(trusted_current)
        prior_cp=GENESIS if previous_checkpoint is None else sha64(previous_checkpoint)
        prior_ack=GENESIS if previous_ack is None else sha64(previous_ack)
        rec,data,digest=exact_ack(self.original_folder,ordinal,self.server,
                                   self.client,self.seal_identity,prior_ack)
        signed,tip=read_checkpoint(self.folder,self.id,ordinal,self.public,
                                   digest,prior_cp,prior_ack)
        if tip!=trusted:raise Hold("retained checkpoint rollback or substituted history")
        if original_journal is not None:
            row=original_journal.db.execute(
                "SELECT ack_sha,acknowledgment FROM consumed WHERE ordinal=?",(ordinal,)
            ).fetchone()
            if row is None or row[0]!=digest or row[1]!=raw(rec):
                raise Hold("original journal rollback or substituted acknowledgment")
        return {"ordinal":ordinal,"tip":tip,"ack_sha256":digest,
                "status":"EXACT_RETAINED_ACK_HIGHWATER",
                "independent_custody":"HOLD"}
