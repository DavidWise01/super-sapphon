"""SAPPHON-621: frozen verifier highwater snapshots and exact rollback checks.

A separately pinned Ed25519 seal signs a frozen SAPPHON-620 verifier tip,
ordinal and exact signed checkpoint digest. An append-only create-only seal
directory is used for local test retention; verifier must receive the
CURRENT trusted seal hash out-of-band, never infer it from that directory.
A restored old SQLite snapshot fails against a newer trusted seal.
No external operator or distributed atomic commit is demonstrated.
"""
import base64
import json
import os
import re
from pathlib import Path

from dual_highwater614 import Hold,H,raw,pub_bytes
from checkpoint619 import GENESIS,sha64,read_checkpoint

PROTOCOL="SAPPHON-621-frozen-verifier-seal-v1"

def seal_path(directory,identity,seq):
    if not isinstance(identity,str) or re.fullmatch(r"[A-Za-z0-9_-]{8,64}",identity) is None:
        raise Hold("invalid seal enrollment")
    if type(seq) is not int or seq<1:raise Hold("invalid seal ordinal")
    return Path(directory)/f"{identity}.{seq:012d}.seal.json"

def verify_seal(seal,public,identity,ordinal,tip,previous):
    if not isinstance(seal,dict) or set(seal)!={"body","signature"}:
        raise Hold("invalid historical seal")
    body=seal["body"]
    if not isinstance(body,dict) or set(body)!={"protocol","identity",
       "signer_key","ordinal","verifier_tip","previous_seal"}:
        raise Hold("invalid seal fields")
    if body["protocol"]!=PROTOCOL or body["identity"]!=identity or body["signer_key"]!=H(pub_bytes(public)):
        raise Hold("seal enrollment mismatch")
    if type(body["ordinal"]) is not int or body["ordinal"]!=ordinal:
        raise Hold("seal historical ordinal mismatch")
    if body["verifier_tip"]!=sha64(tip) or body["previous_seal"]!=sha64(previous):
        raise Hold("seal historical rollback or predecessor substitution")
    try:
        signature=base64.b64decode(seal["signature"],validate=True)
        if len(signature)!=64:raise ValueError("wrong signature size")
        public.verify(signature,raw(body))
    except Exception as exc:raise Hold("forged seal signature") from exc
    return H(raw(seal))

def read_seal(directory,identity,seq,public,tip,previous):
    p=seal_path(directory,identity,seq)
    if p.is_symlink() or not p.is_file():raise Hold("missing immutable original seal")
    data=p.read_bytes()
    if len(data)>8192:raise Hold("oversized immutable seal")
    try:seal=json.loads(data)
    except (UnicodeError,json.JSONDecodeError) as exc:raise Hold("malformed historical seal") from exc
    if data!=raw(seal)+b"\n":raise Hold("noncanonical historical seal bytes")
    return seal,verify_seal(seal,public,identity,seq,tip,previous)

def sync_dir(directory):
    fd=os.open(directory,os.O_RDONLY|os.O_DIRECTORY)
    try:os.fsync(fd)
    finally:os.close(fd)

class FrozenHighwater621:
    def __init__(self,directory,identity,signer):
        self.folder=Path(directory)
        if self.folder.is_symlink() or not self.folder.is_dir():
            raise Hold("unsafe seal retention directory")
        seal_path(directory,identity,1)
        self.identity=identity
        self.signer=signer
        self.public=signer.public_key()

    def _local(self,verifier):
        local=verifier.tip()
        if local is None:raise Hold("original verifier journal is empty")
        ordinal,tip,previous,record=local
        if type(ordinal) is not int or ordinal<1 or record.get("body",{}).get("ordinal")!=ordinal:
            raise Hold("invalid verifier ordinal")
        if record["body"]["prior_checkpoint"]!=previous or record["body"]["witness_key"]!=H(pub_bytes(verifier.public)):
            raise Hold("verifier checkpoint predecessor or enrollment changed")
        return ordinal,tip

    def issue(self,verifier,retained_previous_seal=None):
        ordinal,tip=self._local(verifier)
        previous=GENESIS if retained_previous_seal is None else sha64(retained_previous_seal)
        target=seal_path(self.folder,self.identity,ordinal)
        if target.exists() or target.is_symlink():raise Hold("seal ordinal already frozen")
        if ordinal==1:
            if retained_previous_seal is not None:raise Hold("non-genesis seal predecessor")
        else:
            if retained_previous_seal is None:raise Hold("previous historical seal pin required")
            prior=seal_path(self.folder,self.identity,ordinal-1)
            if prior.is_symlink() or not prior.is_file():
                raise Hold("prior sealed original missing")
            data=prior.read_bytes()
            try:record=json.loads(data)
            except (UnicodeError,json.JSONDecodeError) as exc:raise Hold("bad prior seal") from exc
            if data!=raw(record)+b"\n" or H(raw(record))!=previous:
                raise Hold("trusted previous seal differs")
            body=record.get("body",{})
            if body.get("protocol")!=PROTOCOL or body.get("identity")!=self.identity or body.get("ordinal")!=ordinal-1:
                raise Hold("prior seal enrollment or ordinal changed")
            try:
                signature=base64.b64decode(record["signature"],validate=True)
                if len(signature)!=64:raise ValueError("bad prior signature")
                self.public.verify(signature,raw(body))
            except Exception as exc:raise Hold("prior seal signature invalid") from exc
        body={"protocol":PROTOCOL,"identity":self.identity,
              "signer_key":H(pub_bytes(self.public)),"ordinal":ordinal,
              "verifier_tip":tip,"previous_seal":previous}
        signed={"body":body,"signature":base64.b64encode(self.signer.sign(raw(body))).decode()}
        signature_tip=verify_seal(signed,self.public,self.identity,ordinal,tip,previous)
        data=raw(signed)+b"\n"
        stage=self.folder/f".{target.name}.stage"
        if stage.exists() or stage.is_symlink():raise Hold("unresolved seal stage")
        fd=os.open(stage,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o444)
        with os.fdopen(fd,"wb") as out:
            out.write(data);out.flush();os.fsync(out.fileno())
        sync_dir(self.folder)
        try:os.link(stage,target,follow_symlinks=False)
        except FileExistsError as exc:raise Hold("racing seal ordinal") from exc
        sync_dir(self.folder)
        if target.read_bytes()!=data:raise Hold("published seal bytes differ")
        stage.unlink();sync_dir(self.folder)
        return {"status":"LOCAL_SIGNED_SEAL","ordinal":ordinal,"tip":signature_tip}

    def audit(self,verifier,expected_ordinal,expected_verifier_tip,
              retained_previous_seal,current_trusted_seal):
        current=sha64(current_trusted_seal)
        ordinal,tip=self._local(verifier)
        if ordinal!=expected_ordinal or tip!=sha64(expected_verifier_tip):
            raise Hold("verifier journal rolled back or substituted")
        prev=GENESIS if expected_ordinal==1 and retained_previous_seal is None else sha64(retained_previous_seal)
        _,observed=read_seal(self.folder,self.identity,ordinal,self.public,tip,prev)
        if observed!=current:raise Hold("retained historical seal rolled back or substituted")
        return {"status":"EXACT_TRUSTED_HIGHWATER_SEAL","ordinal":ordinal,
                "verifier_tip":tip,"seal_tip":observed,
                "independent_custody":"HOLD"}
