#!/usr/bin/env python3
"""SAPPHON-264 16 graph mutation, cross-branch replay, and fork tests."""
import base64,copy,unittest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
import sapphon_264_deep_dag_mutation as gate
from sapphon_259_rotation_ancestry import SCHEMA as RSCHEMA
from test_sapphon_262_multiparent_merge import fixture as earlier,D,ORIGIN,B,C
from test_sapphon_252_nonce_escrow_rollback import manifest,fetch

E="source-owner-E";F="source-owner-F";G="source-owner-G"
EDGES=[[ORIGIN,B],[ORIGIN,C],[B,D],[C,D],[D,E],[D,F],[E,G],[F,G]]
def pem(key):return key.public_key().public_bytes(Encoding.PEM,PublicFormat.SubjectPublicKeyInfo).decode()
def rotate(old_record,oldkey,new_record,newkey):
    p={"schema":RSCHEMA,"old_custodian_id":old_record["custodian_id"],
       "new_custodian_id":new_record["custodian_id"],
       "old_receipt_sha256":gate.digest(old_record["receipt"]),
       "new_receipt_sha256":gate.digest(new_record["receipt"]),
       "new_escrow_epoch":new_record["receipt"]["payload"]["claimed_retention_epoch"],
       "source_ancestry_root":old_record["claimed_ancestry_root"]}
    return {"payload":p,"old_public_key_pem":pem(oldkey),"new_public_key_pem":pem(newkey),
       "old_signature_base64":base64.b64encode(oldkey.sign(gate.canon(p))).decode(),
       "new_signature_base64":base64.b64encode(newkey.sign(gate.canon(p))).decode()}
def make_child(prior,new_id,key,epoch,row,hashval):
    ob=copy.deepcopy(prior);ob["custodian_id"]=new_id
    p=ob["receipt"]["payload"];p["claimed_custodian"]=new_id
    p["claimed_retention_epoch"]=epoch;p["row_count"]=row
    p["ledger_sha256"]=hashval
    ob["advertised_sequence"]=row;ob["receipt"]["public_key_pem"]=pem(key)
    ob["key_pin"]=gate.hashlib.sha256(pem(key).encode()).hexdigest()
    ob["receipt"]["signature_base64"]=base64.b64encode(key.sign(gate.canon(p))).decode()
    return ob
def fixture():
    stages,rotations,nonce,akey,bkey,ckey,dkey=earlier()
    d=stages[-1][0];ekey=Ed25519PrivateKey.generate();fkey=Ed25519PrivateKey.generate()
    gkey=Ed25519PrivateKey.generate()
    e=make_child(d,E,ekey,4,9,"1"*64)
    f=make_child(d,F,fkey,4,9,"2"*64)
    g=make_child(e,G,gkey,5,10,"3"*64)
    stages.extend([[e],[f],[g]])
    rotations.extend([rotate(d,dkey,e,ekey),rotate(d,dkey,f,fkey),
                      rotate(e,ekey,g,gkey),rotate(f,fkey,g,gkey)])
    # G -> A: locally dual-signed, but would cycle and cannot bind an
    # advancing epoch with A's historical signed receipt.
    cycle=rotate(g,gkey,stages[1][0],akey)
    replay=copy.deepcopy(rotations[2])
    stranger=Ed25519PrivateKey.generate()
    renamed=make_child(g,"unobserved-renamed-X",stranger,6,11,"4"*64)
    cross=rotate(renamed,stranger,g,gkey)
    return stages,rotations,[cycle,replay,cross],nonce

class Tests(unittest.TestCase):
 def setUp(self):
    self.stages,self.rotations,self.attacks,self.nonce=fixture()
    self.forks=manifest();self.edges=copy.deepcopy(EDGES)
 def audit(self,fetcher=fetch):
    return gate.assess(self.stages,self.rotations,self.attacks,self.nonce,
                      self.forks,ORIGIN,self.edges,fetcher)
 def test_eight_qualified_graph_edges(self):
    r=self.audit()
    self.assertEqual(sum(len(v) for v in r["qualified_multi_parent_graph"].values()),8)
 def test_g_has_two_parents(self):
    self.assertEqual(set(self.audit()["qualified_multi_parent_graph"][G]),{E,F})
 def test_all_seven_identities_tainted(self):
    self.assertEqual(len(self.audit()["transitive_taint"]),7)
    self.assertTrue(all(c["inherits_origin_conflict"] for c in self.audit()["transitive_taint"].values()))
 def test_original_conflict_preserved(self):
    self.assertEqual(len(self.audit()["all_original_signed_equivocations"]),1)
 def test_depth_four_ancestors(self):
    self.assertEqual(set(self.audit()["transitive_taint"][G]["complete_ancestors"]),{ORIGIN,B,C,D,E,F})
 def test_deep_signed_cycle_detected(self):
    r=self.audit()
    self.assertTrue(r["all_attack_declarations_retained"][0]["signed"])
    self.assertIn("DEEP_ANCESTRY_CYCLE_INJECTION",r["faults"])
 def test_existing_edge_replay(self):
    self.assertIn("EXISTING_EDGE_REPLAY",self.audit()["faults"])
 def test_renamed_unobserved_endpoint(self):
    self.assertIn("RENAMED_OR_UNOBSERVED_ENDPOINT",self.audit()["faults"])
 def test_no_attack_promoted(self):
    self.assertFalse(any(a["promoted_to_qualified_graph"] for a in self.audit()["all_attack_declarations_retained"]))
 def test_forged_cycle_signature(self):
    self.attacks[0]["old_signature_base64"]="forged"
    self.assertIn("ATTACK_DUAL_SIGNATURE_INVALID",self.audit()["faults"])
 def test_duplicate_injected_declaration(self):
    self.attacks.append(copy.deepcopy(self.attacks[0]))
    self.assertIn("DUPLICATE_INJECTED_DECLARATION",self.audit()["faults"])
 def test_missing_graph_edge(self):
    self.rotations.pop()
    self.assertIn("QUALIFIED_DAG_EDGES_MISMATCH",self.audit()["faults"])
 def test_order_invariant_graph_digest(self):
    before=self.audit()["order_independent_graph_state_sha256"]
    self.rotations.reverse()
    self.assertEqual(before,self.audit()["order_independent_graph_state_sha256"])
 def test_missing_fork_one(self):
    self.forks=self.forks[1:]
    self.assertIn("BOTH_COMPLETE_HISTORICAL_FORKS_REQUIRED",self.audit()["faults"])
 def test_missing_fork_two(self):
    self.forks=self.forks[:1]
    self.assertIn("BOTH_COMPLETE_HISTORICAL_FORKS_REQUIRED",self.audit()["faults"])
 def test_complete_forks_no_recovery_and_digest(self):
    r=self.audit();self.assertEqual(r["independently_authenticated_witnesses"],0)
    self.assertFalse(r["recovery_authorized"]);self.assertFalse(r["lock_cleared"])
    for s in r["full_predecessor_evidence"]["all_stage_evidence"]:
        f=s["full_source_audit"]["complete_remote_fork_readback"]
        self.assertEqual(f["complete_branches_verified"],2)
        self.assertEqual(len(f["forks_retained"]),1)
    h=r.pop("evidence_sha256");self.assertEqual(h,gate.digest(r))
if __name__=="__main__":unittest.main()
