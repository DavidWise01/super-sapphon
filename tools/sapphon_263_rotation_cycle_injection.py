#!/usr/bin/env python3
"""SAPPHON-263 — cycle injection, edge replay, and disconnected-parent audit.

Observe every adversarial dual-signed declaration even if its endpoint receipt
or epoch is disqualified. Never mistake signature validity for qualified
ancestry. Keep historical B/C -> D and A's signed contradiction. Recovery HOLD.
"""
import argparse,hashlib,json,pathlib
import sapphon_262_multiparent_merge as previous
import sapphon_259_rotation_ancestry as rotation
import sapphon_241_full_fork_readback as fork_reader

SCHEMA="sapphon-263-cyclic-ancestry-injection-v1"
MAX_FILE=4*1024*1024
MAX_ATTEMPTS=24
def canonical(x):return json.dumps(x,sort_keys=True,separators=(",",":"),ensure_ascii=True).encode()
def digest(x):return hashlib.sha256(canonical(x)).hexdigest()
def path_exists(graph,start,target):
    visited=set();stack=[start]
    while stack:
        node=stack.pop()
        if node==target:return True
        if node in visited:continue
        visited.add(node)
        stack.extend(graph.get(node,()))
    return False

def assess(stages,rotations,attempts,nonce,manifest,origin,parents,successor,
           fetcher=fork_reader.remote.fetch_https):
    baseline=previous.assess(stages,rotations,nonce,manifest,origin,parents,successor,fetcher)
    faults=list(baseline["faults"])
    graph={parent:list(names) for parent,names in baseline["qualified_parent_multimap"].items()}
    enrollment=baseline["full_predecessor_qualification"]["all_known_signed_custodians"]
    if type(attempts) is not list or len(attempts)>MAX_ATTEMPTS:
        faults.append("ATTACK_INVENTORY_INVALID");attempts=[]
    observed=[];fingerprints=set()
    qualified_graph_edges={(p,c) for c,ps in graph.items() for p in ps}
    for index,declaration in enumerate(attempts):
        local=[]
        p=declaration.get("payload") if type(declaration) is dict else None
        source=p.get("old_custodian_id") if type(p) is dict else None
        dest=p.get("new_custodian_id") if type(p) is dict else None
        if type(source) is not str or type(dest) is not str:
            local.append("ATTACK_EDGE_SCHEMA_INVALID")
            source=source if type(source) is str else None
            dest=dest if type(dest) is str else None
        # Forensics independently check both signatures even when endpoints
        # lack a qualifying receipt. Locally signed != custody-qualified.
        signed=False
        if type(declaration) is dict and type(p) is dict:
            signed=(rotation.verify(declaration.get("old_public_key_pem",""),
                      declaration.get("old_signature_base64",""),p)
                    and rotation.verify(declaration.get("new_public_key_pem",""),
                      declaration.get("new_signature_base64",""),p))
        if not signed:local.append("ROTATION_SIGNATURE_PAIR_INVALID")
        if type(p) is dict and p.get("schema")!=rotation.SCHEMA:
            local.append("ROTATION_SCHEMA_INVALID")
        key=digest(declaration)
        if key in fingerprints:local.append("DUPLICATED_ATTACK_DECLARATION")
        fingerprints.add(key)
        if source is not None and dest is not None:
            if (source,dest) in qualified_graph_edges:
                local.append("REPLAY_OF_QUALIFIED_ROTATION_EDGE")
            if source==dest or path_exists(graph,source,dest):
                # Here graph maps CHILD -> PARENT, so if source already has
                # destination as an ancestor, source -> destination closes a cycle.
                local.append("ANCESTRY_CYCLE_INJECTION")
            if source not in enrollment or dest not in enrollment:
                local.append("UNOBSERVED_ROTATION_ENDPOINT")
            if signed and (source,dest) not in qualified_graph_edges:
                local.append("SIGNED_BUT_UNQUALIFIED_ROTATION_CLAIM")
        # Check the exact signed payload against authoritative observed
        # receipts and known keys; do not add any attempt to qualified graph.
        if type(declaration) is dict:
            problems,_=rotation.verify_rotation(declaration,enrollment,set())
            local.extend(problems)
        observed.append({"index":index,"full_declaration":declaration,
            "dual_signature_valid":signed,
            "attempted_parent":source,"attempted_child":dest,
            "promoted_to_qualified_graph":False,
            "faults":sorted(set(local))})
        faults.extend(local)
    if not attempts:faults.append("NO_ADVERSARIAL_INJECTION_SUBMITTED")
    if set(graph.get(successor,[]))!=set(parents):
        faults.append("COMPETING_PARENT_HISTORY_NOT_PRESERVED")
    if len(baseline["original_equivocations_retained"])<1:
        faults.append("ANCIENT_SIGNED_CONTRADICTION_MISSING")
    for step in baseline["full_predecessor_qualification"]["all_stage_evidence"]:
        f=step["full_source_audit"]["complete_remote_fork_readback"]
        if f["complete_branches_verified"]!=2 or len(f["forks_retained"])!=1:
            faults.append("BOTH_COMPLETE_FORK_HISTORIES_REQUIRED")
    report={"schema":SCHEMA,"state":"CYCLIC_ROTATION_INJECTION_FORENSIC_HOLD",
      "complete_baseline_ancestry_retained":baseline,
      "all_injected_rotation_declarations":observed,
      "conserved_qualified_parent_multimap":graph,
      "ancestral_signed_equivocation":baseline["original_equivocations_retained"],
      "faults":sorted(set(faults)),
      "blockers":sorted(set(faults+[
        "SOURCE_OWNED_SIGNING_KEYS_NOT_INDEPENDENT_CUSTODY",
        "UNQUALIFIED_ROTATIONS_NEVER_PROMOTED",
        "EXTERNAL_MONOTONIC_HIGHWATER_UNVERIFIED",
        "ORIGINAL_SIGNED_HISTORY_INDEPENDENT_CUSTODY_UNVERIFIED",
        "AUTHENTICATED_UTC_UNVERIFIED"])),
      "independently_authenticated_witnesses":0,
      "reconciliation":"NO_WINNER_SELECTED",
      "recovery_authorized":False,"lock_cleared":False,"decision":"HOLD"}
    report["evidence_sha256"]=digest(report)
    return report

def main():
    p=argparse.ArgumentParser()
    for field in ("stages","rotations","attempts","nonce","manifest","origin","parents","successor","out"):
        p.add_argument("--"+field,required=True)
    args=p.parse_args()
    def read(name):
        f=pathlib.Path(name)
        if f.stat().st_size>MAX_FILE:raise ValueError("FILE_BOUND")
        return json.loads(f.read_text())
    r=assess(read(args.stages),read(args.rotations),read(args.attempts),
             args.nonce,read(args.manifest),args.origin,read(args.parents),args.successor)
    output=pathlib.Path(args.out);output.parent.mkdir(parents=True,exist_ok=True)
    output.write_text(json.dumps(r,sort_keys=True,indent=2)+"\n")
    print(r["state"],len(r["all_injected_rotation_declarations"]),r["decision"])
if __name__=="__main__":main()
