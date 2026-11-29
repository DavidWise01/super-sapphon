#!/usr/bin/env python3
"""SAPPHON-260 transitive custody signer rotation and identity laundering HOLD.

Source-owned keys and declared ancestry do not establish independent custody.
Every qualified rotation must be rooted in observed dual-signed predecessor
receipts. A poisoned ancestry remains visible at every reachable successor.
No winner, recovery authority or independent witness promotion.
"""
import argparse,hashlib,json,pathlib
import sapphon_259_rotation_ancestry as prior
import sapphon_241_full_fork_readback as fork_read

SCHEMA="sapphon-260-transitive-rotation-v1"
MAX_FILE=4*1024*1024
def canonical(value):
    return json.dumps(value,sort_keys=True,separators=(",",":"),ensure_ascii=True).encode()
def digest(value):return hashlib.sha256(canonical(value)).hexdigest()

def assess(stages,rotations,challenge_nonce,manifest,required_path=None,
           fetcher=fork_read.remote.fetch_https):
    prev=prior.assess(stages,rotations,challenge_nonce,manifest,fetcher)
    errors=list(prev["faults"])
    lineage=dict(prev["source_owned_rotation_lineage"])
    known=prev["all_known_signed_custodians"]
    if required_path is None:required_path=[]
    if type(required_path) is not list or len(required_path)<2 or len(required_path)>16 or any(
            type(x) is not str or not x for x in required_path):
        errors.append("REQUIRED_ANCESTRY_PATH_INVALID");required_path=[]
    if len(set(required_path))!=len(required_path):
        errors.append("REQUIRED_ANCESTRY_CYCLE")
    edges=[]
    for index,rotation in enumerate(prev["all_rotation_declarations"]):
        payload=rotation.get("declaration_retained",{}).get("payload",{})
        if type(payload) is not dict:continue
        source=payload.get("old_custodian_id");target=payload.get("new_custodian_id")
        edges.append({"index":index,"old_id":source,"new_id":target,
                      "cryptographically_qualified":rotation["signature_pair_valid"],
                      "faults":rotation["faults"]})
    if len(edges)<len(required_path)-1:
        errors.append("MISSING_ROTATION_LINK")
    for parent,child in zip(required_path,required_path[1:]):
        if lineage.get(child)!=parent:
            errors.append("REQUIRED_ROTATION_LINK_MISSING")
        if parent not in known or child not in known:
            errors.append("REQUIRED_ENDPOINT_UNOBSERVED")
    # All known successor labels must be attributable to a contiguous root:
    # silently inserted "clean" identities are never accepted as descendants.
    def root_of(ident):
        traversed=set()
        while ident in lineage:
            if ident in traversed:return None
            traversed.add(ident)
            ident=lineage[ident]
        return ident
    if any(root_of(ident) is None for ident in known):
        errors.append("ROTATION_ANCESTRY_CYCLE")
    anchored_root=required_path[0] if required_path else None
    if anchored_root is not None:
        for target in required_path[1:]:
            if root_of(target)!=anchored_root:
                errors.append("TRANSITIVE_CUSTODY_ANCESTRY_DISCONNECTED")
        extra=[name for name in known if name not in required_path]
        if extra:errors.append("UNBOUND_ADDITIONAL_CUSTODIAN_IDENTITY")
    original_conflicts=prev["historical_equivocation_by_ancestry"].get(anchored_root,[])
    if not original_conflicts:errors.append("ORIGINAL_EQUIVOCATION_ARCHIVE_MISSING")
    taint={}
    for ident in required_path:
        parent=root_of(ident)
        taint[ident]=bool(original_conflicts) and parent==anchored_root
        if not taint[ident]:errors.append("HISTORICAL_CONTRADICTION_NOT_INHERITED")
    for stage in prev["all_stage_evidence"]:
        readback=stage["full_source_audit"]["complete_remote_fork_readback"]
        if readback["complete_branches_verified"]!=2 or len(readback["forks_retained"])!=1:
            errors.append("BOTH_COMPLETE_FORK_HISTORIES_REQUIRED")
    report={"schema":SCHEMA,"state":"TRANSITIVE_SIGNER_ROTATION_HISTORY_HOLD",
        "predecessor_assessment_retained":prev,
        "required_path":required_path,"rotation_edges_retained":edges,
        "cryptographically_linked_source_owned_lineage":lineage,
        "original_historical_contradictions_retained":original_conflicts,
        "transitive_historical_taint":taint,
        "faults":sorted(set(errors)),
        "blockers":sorted(set(errors+[
          "KEY_ROTATION_PROVENANCE_SOURCE_OWNED",
          "EXTERNAL_CUSTODIAN_CONTROL_NOT_AUTHENTICATED",
          "DURABLE_EXTERNALLY_PROVISIONED_HIGHWATER_UNVERIFIED",
          "INDEPENDENT_COMPLETE_SIGNED_FORK_CUSTODY_UNVERIFIED",
          "AUTHENTICATED_UTC_UNVERIFIED"])),
        "independently_authenticated_witnesses":0,
        "reconciliation":"NO_WINNER_SELECTED",
        "recovery_authorized":False,"lock_cleared":False,"decision":"HOLD"}
    report["evidence_sha256"]=digest(report)
    return report

def main():
    p=argparse.ArgumentParser()
    for name in ("stages","rotations","nonce","manifest","path","out"):
        p.add_argument("--"+name,required=True)
    a=p.parse_args()
    def read(s):
        f=pathlib.Path(s)
        if f.stat().st_size>MAX_FILE:raise ValueError("INPUT_TOO_LARGE")
        return json.loads(f.read_text())
    report=assess(read(a.stages),read(a.rotations),a.nonce,read(a.manifest),read(a.path))
    target=pathlib.Path(a.out);target.parent.mkdir(parents=True,exist_ok=True)
    target.write_text(json.dumps(report,sort_keys=True,indent=2)+"\n")
    print(report["state"],sum(report["transitive_historical_taint"].values()),report["decision"])
if __name__=="__main__":main()
