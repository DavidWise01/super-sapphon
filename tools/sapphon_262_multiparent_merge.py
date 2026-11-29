#!/usr/bin/env python3
"""SAPPHON-262 multi-parent rotation DAG and re-merge ancestry HOLD.

Never reduce a multi-parent ancestry graph to a last-writer-wins dictionary.
All source-owned signature claims and competing fork bodies are evidence, not
independent custody. No winner, no recovery.
"""
import argparse,hashlib,json,pathlib
import sapphon_259_rotation_ancestry as previous
import sapphon_241_full_fork_readback as fork_reader

SCHEMA="sapphon-262-multiparent-ancestry-v1"
MAX_FILE=4*1024*1024
def canonical(v):return json.dumps(v,sort_keys=True,separators=(",",":"),ensure_ascii=True).encode()
def digest(v):return hashlib.sha256(canonical(v)).hexdigest()

def assess(stages,rotations,nonce,manifest,origin,parents,successor,
           fetcher=fork_reader.remote.fetch_https):
    predecessor=previous.assess(stages,rotations,nonce,manifest,fetcher)
    faults=list(predecessor["faults"])
    if type(origin) is not str or not origin or type(successor) is not str or not successor:
        faults.append("ANCESTRY_ENDPOINT_INVALID")
    if type(parents) is not list or len(parents)!=2 or len(set(parents))!=2 or any(
          type(p) is not str or not p for p in parents):
        faults.append("TWO_DISTINCT_PARENTS_REQUIRED");parents=[]
    graph={};all_edges=[];seen=set();enrollment=predecessor["all_known_signed_custodians"]
    for index,item in enumerate(predecessor["all_rotation_declarations"]):
        declaration=item.get("declaration_retained")
        payload=declaration.get("payload") if type(declaration) is dict else None
        if type(payload) is not dict:continue
        parent=payload.get("old_custodian_id");child=payload.get("new_custodian_id")
        if type(parent) is not str or type(child) is not str:continue
        edge={"index":index,"parent":parent,"child":child,"qualified":item["signature_pair_valid"],
              "errors":item["faults"],"full_declaration":declaration}
        all_edges.append(edge)
        key=(parent,child)
        if key in seen:faults.append("REPLAYED_ROTATION_EDGE")
        seen.add(key)
        if item["signature_pair_valid"]:
            graph.setdefault(child,[]).append(parent)
    # Detect cycles before ancestry traversal. Any cycle fails closed.
    def ancestors(node):
        visiting=set();visited=set();result=set();cycle=False
        def visit(current):
            nonlocal cycle
            if current in visiting:cycle=True;return
            if current in visited:return
            visiting.add(current)
            for parent in graph.get(current,[]):
                result.add(parent);visit(parent)
            visiting.remove(current);visited.add(current)
        visit(node)
        return sorted(result),cycle
    for node in set(graph)|set(enrollment):
        _,cycle=ancestors(node)
        if cycle:faults.append("ROTATION_ANCESTRY_CYCLE")
    qualified_parents=set(graph.get(successor,[]))
    if parents and qualified_parents!=set(parents):
        faults.append("COMPETING_PARENT_EDGE_MISSING_OR_UNEXPECTED")
    if len(qualified_parents)<2:faults.append("MULTIPARENT_MERGE_UNQUALIFIED")
    inherited_ancestors,cyclic=ancestors(successor)
    if cyclic:faults.append("MERGED_ANCESTRY_CYCLE")
    if origin not in inherited_ancestors:
        faults.append("ORIGINAL_CONFLICT_ANCESTOR_LOST")
    for parent in parents:
        if parent not in inherited_ancestors:faults.append("PARENT_HISTORY_ERASED")
        ancestors_of_parent,_=ancestors(parent)
        if origin not in ancestors_of_parent:faults.append("PARENT_UNLINKED_FROM_ORIGINAL")
    roots={}
    # Re-derive source-owned conflicts from all retained signed stage claims:
    # predecessor's single-parent map must NOT determine multi-parent taint.
    for stage in predecessor["all_stage_evidence"]:
        audit=stage["full_source_audit"]
        for claim in audit["valid_source_owned_signed_claims"]:
            key=(claim["id"],claim["escrow_epoch"],claim["row_count"])
            state=(claim["head"],claim["ledger_digest"])
            roots.setdefault(key,{}).setdefault(state,[]).append({
                "stage":stage["stage"],"receipt_sha256":claim["receipt_sha256"]})
        fork=audit["complete_remote_fork_readback"]
        if fork["complete_branches_verified"]!=2 or len(fork["forks_retained"])!=1:
            faults.append("BOTH_COMPLETE_FORK_HISTORIES_REQUIRED")
    conflicts=[{"custodian_id":key[0],"epoch":key[1],"row_count":key[2],
                "distinct_states":[{"head":s[0],"ledger_digest":s[1],"observations":obs}
                    for s,obs in states.items()]}
         for key,states in roots.items() if len(states)>1]
    old_conflicts=[x for x in conflicts if x["custodian_id"]==origin]
    if not old_conflicts:faults.append("ORIGINAL_SIGNED_EQUIVOCATION_MISSING")
    ancestry_claims={name:{"ancestors":ancestors(name)[0],
        "inherits_original_conflict":bool(old_conflicts) and (
            name==origin or origin in ancestors(name)[0])}
            for name in [origin]+parents+[successor] if type(name) is str}
    if not ancestry_claims.get(successor,{}).get("inherits_original_conflict"):
        faults.append("MERGED_SUCCESSOR_LAUNDERED_CONTRADICTION")
    if parents:
        for name in parents:
            if not ancestry_claims.get(name,{}).get("inherits_original_conflict"):
                faults.append("COMPETING_PARENT_LAUNDERED_CONTRADICTION")
    # Concurrent B/C ancestry is deliberately retained as competing proof
    # claims; even matching head/receipt data cannot make either a winner.
    result={"schema":SCHEMA,"state":"MULTIPARENT_CUSTODY_REMERGE_NONDESTRUCTIVE_HOLD",
        "full_predecessor_qualification":predecessor,
        "all_signed_rotation_edges_retained":all_edges,
        "qualified_parent_multimap":{k:sorted(v) for k,v in graph.items()},
        "expected_origin":origin,"expected_competing_parents":parents,
        "expected_merged_successor":successor,
        "merged_successor_ancestors":inherited_ancestors,
        "all_signed_equivocations_retained":conflicts,
        "original_equivocations_retained":old_conflicts,
        "every_claimed_ancestry_taint":ancestry_claims,
        "faults":sorted(set(faults)),
        "blockers":sorted(set(faults+[
            "MULTIPARENT_KEY_SIGNERS_SOURCE_OWNED",
            "THREE_INDEPENDENT_CUSTODY_ANCESTRIES_UNVERIFIED",
            "REAL_DURABLE_REMOTE_HIGHWATER_UNVERIFIED",
            "COMPLETE_ORIGINAL_SIGNED_SESSION_FORK_CUSTODY_UNVERIFIED",
            "AUTHENTICATED_UTC_UNVERIFIED"])),
        "independently_authenticated_witnesses":0,
        "reconciliation":"NO_WINNER_SELECTED",
        "recovery_authorized":False,"lock_cleared":False,"decision":"HOLD"}
    result["evidence_sha256"]=digest(result)
    return result
def main():
    p=argparse.ArgumentParser()
    for k in ("stages","rotations","nonce","manifest","origin","parents","successor","out"):
        p.add_argument("--"+k,required=True)
    a=p.parse_args()
    def read(path):
        f=pathlib.Path(path)
        if f.stat().st_size>MAX_FILE:raise ValueError("FILE_SIZE_BOUND")
        return json.loads(f.read_text())
    result=assess(read(a.stages),read(a.rotations),a.nonce,read(a.manifest),
                  a.origin,read(a.parents),a.successor)
    target=pathlib.Path(a.out);target.parent.mkdir(parents=True,exist_ok=True)
    target.write_text(json.dumps(result,sort_keys=True,indent=2)+"\n")
    print(result["state"],len(result["merged_successor_ancestors"]),result["decision"])
if __name__=="__main__":main()
