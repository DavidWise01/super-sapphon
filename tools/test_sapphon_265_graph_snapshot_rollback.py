#!/usr/bin/env python3
"""SAPPHON-265: 16 source-owned signed graph snapshot rollback tests."""
import base64,copy,hashlib,unittest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
import sapphon_265_graph_snapshot_rollback as gate
import sapphon_264_deep_dag_mutation as old
from test_sapphon_264_deep_dag_mutation import fixture as make264,EDGES,ORIGIN,G,E,F
from test_sapphon_252_nonce_escrow_rollback import manifest,fetch

def fixture():
    stages,rotations,attacks,nonce=make264()
    reference=old.assess(stages,rotations,attacks,nonce,manifest(),ORIGIN,EDGES,fetch)
    graph=reference["qualified_multi_parent_graph"]
    conflicts=reference["historical_signed_conflicts"]
    known=reference["full_predecessor_evidence"]["all_known_signed_custodians"]
    receipts={ident:c["receipt_sha256"] for ident,c in known.items()}
    forks=reference["full_predecessor_evidence"]["all_stage_evidence"][-1]["full_source_audit"]["complete_remote_fork_readback"]
    fork_digest={c["id"]:c["bytes_sha256"] for c in forks["observations"] if c.get("branch") is not None}
    key=Ed25519PrivateKey.generate()
    public=key.public_key().public_bytes(Encoding.PEM,PublicFormat.SubjectPublicKeyInfo).decode()
    body={"schema":gate.SCHEMA,"challenge_nonce":nonce,"checkpoint_epoch":9,
          "qualified_edges":sorted([list(e) for e in gate.edges(graph)]),
          "ancestry_digest":gate.digest(graph),
          "conflict_digest":gate.digest(conflicts),"conflict_count":len(conflicts),
          "receipt_inventory_digest":gate.digest(receipts),
          "fork_digest_inventory":fork_digest,
          "claimed_custodian":"source-owned-graph-negative-control"}
    envelope={"payload":body,"public_key_pem":public,
              "signature_base64":base64.b64encode(key.sign(gate.canon(body))).decode()}
    prior_graph=copy.deepcopy(graph)
    prior_graph.pop(G)
    snapshot={"qualified_graph":prior_graph,"historical_conflicts":[],
              "signed_receipt_inventory":{k:v for k,v in receipts.items() if k!=G},
              "fork_digest_inventory":copy.deepcopy(fork_digest),
              "snapshot_epoch":7}
    pin=hashlib.sha256(public.encode()).hexdigest()
    return snapshot,envelope,pin,nonce,key,stages,rotations,attacks
class Cases(unittest.TestCase):
 def setUp(self):
    (self.snap,self.env,self.pin,self.nonce,self.key,
     self.stages,self.rotations,self.attacks)=fixture()
    self.forks=manifest()
 def run_audit(self,fetcher=fetch):
    return gate.assess(self.snap,self.env,self.pin,self.nonce,
            self.stages,self.rotations,self.attacks,self.forks,ORIGIN,EDGES,fetcher)
 def resign(self):
    self.env["signature_base64"]=base64.b64encode(
       self.key.sign(gate.canon(self.env["payload"]))).decode()
 def test_entire_rollback_detected(self):
    x=self.run_audit()
    self.assertTrue(x["whole_graph_rollback_exposed_relative_to_retained_checkpoint"],x["faults"])
 def test_both_lost_edges_reported(self):
    x=self.run_audit()
    self.assertEqual(set(tuple(y) for y in x["missing_signed_graph_edges"]),{(E,G),(F,G)})
 def test_historical_contradiction_not_erased(self):
    x=self.run_audit()
    self.assertEqual(len(x["missing_historical_conflicts"]),1)
 def test_missing_signed_receipt_inventory(self):
    self.assertIn(G,self.run_audit()["missing_or_substituted_receipt_claims"])
 def test_signed_checkpoint_valid_against_source_owned_fixture(self):
    self.assertTrue(self.run_audit()["retained_checkpoint_qualified_relative_to_source_owned_evidence"])
 def test_older_snapshot_epoch(self):
    self.assertIn("OLDER_GRAPH_SNAPSHOT_OBSERVED",self.run_audit()["faults"])
 def test_altered_signed_graph_digest(self):
    self.env["payload"]["ancestry_digest"]="f"*64
    self.resign()
    self.assertIn("RETAINED_GRAPH_BODY_SUBSTITUTED",self.run_audit()["faults"])
 def test_altered_signed_historical_conflict(self):
    self.env["payload"]["conflict_digest"]="f"*64
    self.resign()
    self.assertIn("RETAINED_HISTORIC_CONFLICT_BINDING_INVALID",self.run_audit()["faults"])
 def test_wrong_checkpoint_key_pin(self):
    self.pin="0"*64
    self.assertIn("GRAPH_SIGNER_PIN_MISMATCH",self.run_audit()["faults"])
 def test_wrong_nonce(self):
    self.nonce="f"*64
    self.assertIn("GRAPH_CHALLENGE_NONCE_NOT_BOUND",self.run_audit()["faults"])
 def test_corrupt_signature(self):
    self.env["signature_base64"]="bad"
    self.assertIn("GRAPH_CHECKPOINT_SIGNATURE_INVALID",self.run_audit()["faults"])
 def test_restored_snapshot_substituted_fork(self):
    self.snap["fork_digest_inventory"]["branch-alpha"]="f"*64
    self.assertIn("RESTORED_FORK_EVIDENCE_MISSING_OR_SUBSTITUTED",self.run_audit()["faults"])
 def test_retained_checkpoint_not_newer(self):
    self.snap["snapshot_epoch"]=9
    self.assertIn("RETAINED_CHECKPOINT_NOT_NEWER",self.run_audit()["faults"])
 def test_injected_restored_unknown_edge(self):
    self.snap["qualified_graph"]["source-owner-X"]=["source-owner-Y"]
    self.assertIn("RESTORED_GRAPH_UNKNOWN_EDGES",self.run_audit()["faults"])
 def test_missing_complete_fork_body(self):
    self.forks=self.forks[:1]
    self.assertIn("COMPLETE_CONFLICTING_FORK_READBACK_MISSING",self.run_audit()["faults"])
 def test_hold_both_forks_and_hash(self):
    r=self.run_audit()
    self.assertFalse(r["recovery_authorized"])
    self.assertFalse(r["lock_cleared"])
    self.assertEqual(r["independently_authenticated_witnesses"],0)
    x=r["full_reconstructed_source_owned_graph"]["full_predecessor_evidence"]["all_stage_evidence"][-1]["full_source_audit"]["complete_remote_fork_readback"]
    self.assertEqual(x["complete_branches_verified"],2)
    self.assertEqual(len(x["forks_retained"]),1)
    h=r.pop("evidence_sha256");self.assertEqual(h,gate.digest(r))
if __name__=="__main__":unittest.main()
