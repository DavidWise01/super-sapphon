#!/usr/bin/env python3
"""SAPPHON-264: deep multi-parent rotation DAG, mutation and replay forensics.

All cryptographic observations are source-owned simulations. Invalid injections
are retained, never promoted. DAG ordering is canonicalized; historical signed
equivocation and both complete competing fork bodies are conserved. HOLD.
"""
import argparse,hashlib,json,pathlib
import sapphon_259_rotation_ancestry as base
import sapphon_241_full_fork_readback as fork_reader

SCHEMA="sapphon-264-deep-dag-mutation-v1"
MAX_FILE=4*1024*1024
MAX_EDGES=48
def canon(x):return json.dumps(x,sort_keys=True,separators=(",",":"),ensure_ascii=True).encode()
def digest(x):return hashlib.sha256(canon(x)).hexdigest()

def ancestor_set(graph,node):
    result=set();active=set();visited=set();cycle=False
    def walk(n):
        nonlocal cycle
        if n in active:cycle=True;return
        if n in visited:return
        active.add(n)
        for parent in graph.get(n,()):
            result.add(parent)
            walk(parent)
        active.remove(n);visited.add(n)
    walk(node)
    return sorted(result),cycle

def assess(stages,rotations,attacks,nonce,manifest,origin,required_edges,
           fetcher=fork_reader.remote.fetch_https):
    prev=base.assess(stages,rotations,nonce,manifest,fetcher)
    faults=list(prev["faults"])
    known=prev["all_known_signed_custodians"]
    if type(rotations) is not list or len(rotations)>MAX_EDGES:
        faults.append("ROTATION_INVENTORY_BOUNDED");rotations=[]
    if type(attacks) is not list or len(attacks)>MAX_EDGES:
        faults.append("INJECTION_INVENTORY_BOUNDED");attacks=[]
    if type(required_edges) is not list or not required_edges:
        faults.append("REQUIRED_DAG_EDGES_MISSING");required_edges=[]
    graph={};edges=[];edge_keys=set()
    for item in prev["all_rotation_declarations"]:
        d=item["declaration_retained"]
        p=d.get("payload",{}) if type(d) is dict else {}
        old,new=p.get("old_custodian_id"),p.get("new_custodian_id")
        if not isinstance(old,str) or not isinstance(new,str):continue
        qualified=item["signature_pair_valid"]
        row={"parent":old,"child":new,"qualified":qualified,"declaration":d,
             "faults":item["faults"]}
        edges.append(row)
        if qualified:
            if (old,new) in edge_keys:faults.append("DUPLICATE_QUALIFIED_ROTATION_EDGE")
            edge_keys.add((old,new))
            graph.setdefault(new,set()).add(old)
    immutable_graph={k:sorted(v) for k,v in sorted(graph.items())}
    expected={tuple(x) for x in required_edges if type(x) is list and len(x)==2 and
              all(type(z) is str for z in x)}
    if len(expected)!=len(required_edges):faults.append("REQUIRED_EDGE_SCHEMA_INVALID")
    if edge_keys!=expected:faults.append("QUALIFIED_DAG_EDGES_MISMATCH")
    for node in set(graph)|set(known):
        if ancestor_set(graph,node)[1]:faults.append("QUALIFIED_DAG_CYCLE")
    if type(origin) is not str or origin not in known:faults.append("ORIGIN_NOT_OBSERVED")
    # Derive historical conflicts independently from receipts, not the
    # predecessor's last-parent-wins lineage map.
    history={}
    for stage in prev["all_stage_evidence"]:
        a=stage["full_source_audit"]
        for c in a["valid_source_owned_signed_claims"]:
            k=(c["id"],c["escrow_epoch"],c["row_count"])
            state=(c["head"],c["ledger_digest"])
            history.setdefault(k,{}).setdefault(state,[]).append({
                "stage":stage["stage"],"receipt_sha256":c["receipt_sha256"]})
        f=a["complete_remote_fork_readback"]
        if f["complete_branches_verified"]!=2 or len(f["forks_retained"])!=1:
            faults.append("BOTH_COMPLETE_HISTORICAL_FORKS_REQUIRED")
    conflicts=[{"custodian_id":k[0],"epoch":k[1],"row_count":k[2],
                "distinct_signed_states":[{"head":s[0],"ledger_digest":s[1],
                                          "observations":obs}
                   for s,obs in states.items()]}
        for k,states in history.items() if len(states)>1]
    original=[c for c in conflicts if c["custodian_id"]==origin]
    if not original:faults.append("ORIGINAL_EQUIVOCATION_MISSING")
    taint={}
    for name in sorted(known):
        parents,cycle=ancestor_set(graph,name)
        taint[name]={"complete_ancestors":parents,
                     "inherits_origin_conflict":bool(original) and (name==origin or origin in parents)}
        if name!=origin and not taint[name]["inherits_origin_conflict"]:
            faults.append("DISCONNECTED_DESCENDANT_NOT_TAINTED")
    observed_attacks=[];seen_attacks=set()
    for index,d in enumerate(attacks):
        p=d.get("payload",{}) if type(d) is dict else {}
        old,new=p.get("old_custodian_id"),p.get("new_custodian_id")
        errors=[]
        signatures=False
        if type(d) is dict and type(p) is dict:
            signatures=(base.verify(d.get("old_public_key_pem",""),
                          d.get("old_signature_base64",""),p)
                      and base.verify(d.get("new_public_key_pem",""),
                          d.get("new_signature_base64",""),p))
        if not signatures:errors.append("ATTACK_DUAL_SIGNATURE_INVALID")
        # A would-be new rotation parent->child forms a directed cycle if
        # child is already an ancestor of parent.
        if isinstance(old,str) and isinstance(new,str):
            if old==new or new in ancestor_set(graph,old)[0]:
                errors.append("DEEP_ANCESTRY_CYCLE_INJECTION")
            if (old,new) in edge_keys:errors.append("EXISTING_EDGE_REPLAY")
            if old not in known or new not in known:
                errors.append("RENAMED_OR_UNOBSERVED_ENDPOINT")
        else:errors.append("ATTACK_EDGE_SCHEMA_INVALID")
        value=digest(d)
        if value in seen_attacks:errors.append("DUPLICATE_INJECTED_DECLARATION")
        seen_attacks.add(value)
        if type(d) is dict:
            check,_=base.verify_rotation(d,known,set())
            errors.extend(check)
        observed_attacks.append({"index":index,"signed":signatures,
           "source_declaration":d,"attempted_parent":old,"attempted_child":new,
           "promoted_to_qualified_graph":False,"faults":sorted(set(errors))})
        faults.extend(errors)
    if not attacks:faults.append("NO_ADVERSARIAL_ATTACKS")
    invariant={"qualified_edges":sorted([list(e) for e in edge_keys]),
               "origin":origin,
               "signer_receipt_fingerprints":sorted((k,v["receipt_sha256"]) for k,v in known.items()),
               "historical_conflict_fingerprints":sorted(digest(c) for c in conflicts),
               "taint":taint}
    result={"schema":SCHEMA,"state":"DEEP_DAG_GRAPH_MUTATION_CONSERVATION_HOLD",
      "full_predecessor_evidence":prev,"all_qualified_rotation_declarations":edges,
      "all_attack_declarations_retained":observed_attacks,
      "qualified_multi_parent_graph":immutable_graph,
      "required_edges":sorted([list(e) for e in expected]),
      "all_original_signed_equivocations":original,
      "historical_signed_conflicts":conflicts,
      "transitive_taint":taint,
      "order_independent_graph_state_sha256":digest(invariant),
      "faults":sorted(set(faults)),
      "blockers":sorted(set(faults+[
       "SOURCE_OWNED_CUSTODY_KEYS_NOT_INDEPENDENT",
       "REMOTE_DURABLE_HIGHWATER_UNVERIFIED",
       "ORIGINAL_SIGNED_SESSION_FORK_CUSTODY_UNVERIFIED",
       "AUTHENTICATED_UTC_UNVERIFIED"])),
      "independently_authenticated_witnesses":0,
      "reconciliation":"NO_WINNER_SELECTED",
      "recovery_authorized":False,"lock_cleared":False,"decision":"HOLD"}
    result["evidence_sha256"]=digest(result)
    return result

def main():
    p=argparse.ArgumentParser()
    for name in ("stages","rotations","attacks","nonce","manifest","origin","required-edges","out"):
        p.add_argument("--"+name,required=True)
    a=p.parse_args()
    def read(path):
        f=pathlib.Path(path)
        if f.stat().st_size>MAX_FILE:raise ValueError("INPUT_TOO_LARGE")
        return json.loads(f.read_text())
    r=assess(read(a.stages),read(a.rotations),read(a.attacks),a.nonce,
             read(a.manifest),a.origin,read(a.required_edges))
    dest=pathlib.Path(a.out);dest.parent.mkdir(parents=True,exist_ok=True)
    dest.write_text(json.dumps(r,indent=2,sort_keys=True)+"\n")
    print(r["state"],len(r["qualified_multi_parent_graph"]),r["decision"])
if __name__=="__main__":main()
