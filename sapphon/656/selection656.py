"""SAPPHON-656: competing signed witness-checkpoint reconciliation.

All 655 candidate journals are opened against the same enrolled witness.
No journal may supply its own trust pin: caller must obtain sequence,
checkpoint digest, predecessor and 654 highwater from an independent channel.
This code checks cryptographic consistency, not administrative independence.
"""
import json
from pathlib import Path
from dual_highwater614 import H,Hold,raw
from checkpoint619 import GENESIS
from enrollment_freshness648 import HASH
from succession655 import Succession655,body,verify

def sha(value):
    if not isinstance(value,str) or not HASH.fullmatch(value):
        raise Hold("656 authenticated highwater digest required")
    return value

def select_branch(parent654,public,admission_sha,candidates,sequence,
                  checkpoint_tip,checkpoint_previous,retained_654_tip):
    if type(sequence) is not int or sequence<1:
        raise Hold("656 retained sequence invalid")
    for value in (checkpoint_tip,checkpoint_previous,retained_654_tip,admission_sha):
        sha(value)
    if not isinstance(candidates,(tuple,list)) or not 1<=len(candidates)<=16:
        raise Hold("656 bounded candidates required")
    resolved=[Path(p) for p in candidates]
    if len(set(p.resolve() for p in resolved))!=len(resolved):
        raise Hold("656 duplicate candidate path")
    parent_seq,parent_tip=parent654.inspect()
    if parent_seq<1 or parent_tip!=retained_654_tip:
        raise Hold("656 reconciliation highwater rollback")
    matched=[];rejected=[]
    for path in resolved:
        if not path.exists() or path.is_symlink() or path.resolve()==parent654.path.resolve():
            rejected.append(str(path));continue
        try:
            journal=Succession655(path,parent654,public,admission_sha)
            try:
                n,tip=journal.latest()
                if n!=sequence or tip!=checkpoint_tip:
                    rejected.append(str(path));continue
                last=journal.db.execute(
                    "SELECT predecessor,original,tip FROM observations WHERE sequence=?",
                    (sequence,)).fetchone()
                if last is None or last[0]!=checkpoint_previous or last[2]!=tip or H(last[1])!=tip:
                    rejected.append(str(path));continue
                signed=json.loads(last[1])
                b=signed["body"]
                if b["reconciliation_tip"]!=retained_654_tip or b["reconciliation_sequence"]!=parent_seq:
                    rejected.append(str(path));continue
                expected=body(sequence,b["challenge"],checkpoint_previous,
                              retained_654_tip,parent_seq,public,admission_sha)
                if verify(signed,public,expected)!=tip:
                    rejected.append(str(path));continue
                matched.append((path,last[1]))
            finally:journal.close()
        except (Hold,ValueError,TypeError,KeyError):
            rejected.append(str(path))
    if len(matched)!=1:
        raise Hold("656 no unique signed retained checkpoint branch")
    chosen,original=matched[0]
    return {"status":"SIGNED_BRANCH_SELECTED","selected":str(chosen.resolve()),
            "sequence":sequence,"tip":checkpoint_tip,"original":original,
            "refused":len(rejected),"independent_finality":"HOLD"}
