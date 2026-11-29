#!/usr/bin/env python3
"""SAPPHON-266: 16 dual graph/checkpoint rollback, continuity and fork tests."""
import base64,copy,hashlib,unittest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
import sapphon_266_dual_graph_checkpoint_rollback as gate
from test_sapphon_265_graph_snapshot_rollback import fixture as phase265,ORIGIN,EDGES,E,F,G
from test_sapphon_252_nonce_escrow_rollback import manifest,fetch

def fixture():
    snap,later,later_pin,nonce,later_key,stages,rotations,attacks=phase265()
    key=Ed25519PrivateKey.generate()
    pem=key.public_key().public_bytes(Encoding.PEM,PublicFormat.SubjectPublicKeyInfo).decode()
    local_pin=hashlib.sha256(pem.encode()).hexdigest()
    p={"schema":"sapphon-265-signed-graph-highwater-v1",
       "challenge_nonce":nonce,"checkpoint_epoch":snap["snapshot_epoch"],
       "qualified_edges":sorted([list(x) for x in gate.prior.edges(snap["qualified_graph"])]),
       "ancestry_digest":gate.digest(snap["qualified_graph"]),
       "conflict_digest":gate.digest(snap["historical_conflicts"]),
       "conflict_count":len(snap["historical_conflicts"]),
       "receipt_inventory_digest":gate.digest(snap["signed_receipt_inventory"]),
       "fork_digest_inventory":copy.deepcopy(snap["fork_digest_inventory"]),
       "claimed_custodian":"source-owned-old-graph"}
    old={"payload":p,"public_key_pem":pem,
         "signature_base64":base64.b64encode(key.sign(gate.canon(p))).decode()}
    body={"schema":gate.SCHEMA,"challenge_nonce":nonce,
          "old_checkpoint_sha256":gate.digest(old),
          "new_checkpoint_sha256":gate.digest(later),
          "old_signer_pin":local_pin,"new_signer_pin":later_pin,
          "old_epoch":7,"new_epoch":9,
          "source_ancestry_claim":"DavidWise01/super-sapphon-synthetic"}
    link={"payload":body,
          "old_signature_base64":base64.b64encode(key.sign(gate.canon(body))).decode(),
          "new_signature_base64":base64.b64encode(later_key.sign(gate.canon(body))).decode()}
    return snap,old,later,link,local_pin,later_pin,nonce,key,later_key,stages,rotations,attacks

class Cases(unittest.TestCase):
 def setUp(self):
    (self.snap,self.old,self.new,self.link,self.old_pin,self.new_pin,
     self.nonce,self.old_key,self.new_key,self.stages,self.rotations,self.attacks)=fixture()
    self.forks=manifest()
 def audit(self,fetcher=fetch):
    return gate.assess(self.snap,self.old,self.new,self.link,
       self.old_pin,self.new_pin,self.nonce,self.stages,self.rotations,
       self.attacks,self.forks,ORIGIN,EDGES,fetcher)
 def resign(self):
    p=self.link["payload"]
    self.link["old_signature_base64"]=base64.b64encode(self.old_key.sign(gate.canon(p))).decode()
    self.link["new_signature_base64"]=base64.b64encode(self.new_key.sign(gate.canon(p))).decode()
 def test_double_rollback_exposed(self):
    r=self.audit()
    self.assertTrue(r["dual_rollback_exposed_relative_to_later_retained_checkpoint"],r["faults"])
 def test_continuity_signatures_qualify_source_owned(self):
    self.assertTrue(self.audit()["checkpoint_continuity_qualified_source_owned_only"])
 def test_both_missing_edges(self):
    self.assertEqual(set(map(tuple,self.audit()["missing_edges_between_signed_checkpoints"])),{(E,G),(F,G)})
 def test_historical_conflict_missing(self):
    self.assertIn("SIGNED_CHECKPOINT_HISTORIC_CONFLICT_GAP",self.audit()["faults"])
 def test_signed_receipt_missing(self):
    self.assertIn("SIGNED_CHECKPOINT_RECEIPT_GAP",self.audit()["faults"])
 def test_old_graph_binding_mutated(self):
    self.snap["qualified_graph"].pop(E)
    self.assertIn("LOCAL_CHECKPOINT_GRAPH_BINDING_INVALID",self.audit()["faults"])
 def test_old_conflict_binding_mutated(self):
    self.snap["historical_conflicts"].append({"fake":"conflict"})
    self.assertIn("LOCAL_CHECKPOINT_CONFLICT_BINDING_INVALID",self.audit()["faults"])
 def test_old_receipt_inventory_mutated(self):
    self.snap["signed_receipt_inventory"]["fake"]="f"*64
    self.assertIn("LOCAL_CHECKPOINT_RECEIPTS_BINDING_INVALID",self.audit()["faults"])
 def test_old_fork_binding_mutated(self):
    self.snap["fork_digest_inventory"]["branch-alpha"]="f"*64
    self.assertIn("LOCAL_CHECKPOINT_FORK_BINDING_INVALID",self.audit()["faults"])
 def test_old_checkpoint_invalid_signature(self):
    self.old["signature_base64"]="bad"
    self.assertIn("LOCAL_GRAPH_CHECKPOINT_SIGNATURE_INVALID",self.audit()["faults"])
 def test_later_checkpoint_invalid_signature(self):
    self.new["signature_base64"]="bad"
    self.assertIn("RETAINED_GRAPH_CHECKPOINT_SIGNATURE_INVALID",self.audit()["faults"])
 def test_continuity_old_signature_invalid(self):
    self.link["old_signature_base64"]="bad"
    self.assertIn("CONTINUITY_OLD_SIGNATURE_INVALID",self.audit()["faults"])
 def test_continuity_new_signature_invalid(self):
    self.link["new_signature_base64"]="bad"
    self.assertIn("CONTINUITY_NEW_SIGNATURE_INVALID",self.audit()["faults"])
 def test_continuity_receipt_replaced(self):
    self.link["payload"]["new_checkpoint_sha256"]="f"*64
    self.resign()
    self.assertIn("CONTINUITY_NEW_RECEIPT_REPLACED",self.audit()["faults"])
 def test_nonadvancing_continuity_epoch(self):
    self.link["payload"]["new_epoch"]=7
    self.resign()
    self.assertIn("CONTINUITY_NONADVANCING_EPOCH",self.audit()["faults"])
 def test_both_forks_preserved_zero_witness_hold_digest(self):
    r=self.audit()
    evidence=r["whole_previous_qualification"]["full_reconstructed_source_owned_graph"]["full_predecessor_evidence"]["all_stage_evidence"]
    for stage in evidence:
        f=stage["full_source_audit"]["complete_remote_fork_readback"]
        self.assertEqual(f["complete_branches_verified"],2)
        self.assertEqual(len(f["forks_retained"]),1)
    self.assertEqual(r["independently_authenticated_witnesses"],0)
    self.assertFalse(r["recovery_authorized"])
    self.assertFalse(r["lock_cleared"])
    h=r.pop("evidence_sha256");self.assertEqual(h,gate.digest(r))
if __name__=="__main__":unittest.main()
