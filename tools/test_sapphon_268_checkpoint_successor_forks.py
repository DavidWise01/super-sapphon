#!/usr/bin/env python3
"""SAPPHON-268: 16 signed epoch-11 fork and retained custody tests."""
import base64,copy,hashlib,unittest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
import sapphon_268_checkpoint_successor_forks as gate
from test_sapphon_267_three_checkpoint_chain import fixture as prior_fixture,make_link
from test_sapphon_265_graph_snapshot_rollback import ORIGIN,EDGES,E,F,G
from test_sapphon_252_nonce_escrow_rollback import manifest,fetch

def fixture():
    snap,checkpoints,links,nonce,_,key9,key11,stages,rotations,attacks=prior_fixture()
    altkey=Ed25519PrivateKey.generate()
    second=copy.deepcopy(checkpoints[2])
    public=altkey.public_key().public_bytes(Encoding.PEM,PublicFormat.SubjectPublicKeyInfo).decode()
    second["envelope"]["public_key_pem"]=public
    second["key_pin"]=hashlib.sha256(public.encode()).hexdigest()
    second["envelope"]["payload"]["ancestry_digest"]="f"*64
    second["envelope"]["signature_base64"]=base64.b64encode(altkey.sign(
        gate.canon(second["envelope"]["payload"]))).decode()
    branch_a={"label":"epoch11-A-source-owned","checkpoint":checkpoints[2],
              "parent_link":links[1],"common_link":links[0]}
    branch_b={"label":"epoch11-B-contradictory","checkpoint":second,
              "parent_link":make_link(checkpoints[1],second,key9,altkey,nonce),
              "common_link":links[0]}
    return snap,checkpoints[:2],[branch_a,branch_b],nonce,stages,rotations,attacks,altkey,key9

class Cases(unittest.TestCase):
 def setUp(self):
    (self.snap,self.common,self.branches,self.nonce,
     self.stages,self.rotations,self.attacks,self.altkey,self.key9)=fixture()
    self.forks=manifest()
 def audit(self,fetcher=fetch):
    return gate.assess(self.snap,self.common,self.branches,self.nonce,
       self.stages,self.rotations,self.attacks,self.forks,ORIGIN,EDGES,fetcher)
 def test_two_valid_signed_successors(self):
    self.assertTrue(all(x["signed_checkpoint_valid"] for x in self.audit()["all_competing_signed_successor_evidence"]))
 def test_two_valid_parent_links(self):
    self.assertTrue(all(x["parent_link_qualified_source_owned"] for x in self.audit()["all_competing_signed_successor_evidence"]))
 def test_same_epoch_graph_conflict(self):
    self.assertIn("SAME_EPOCH_SIGNED_GRAPH_EQUIVOCATION",self.audit()["faults"])
 def test_conflicting_branch_is_graph_inconsistent(self):
    b=self.audit()["all_competing_signed_successor_evidence"][1]
    self.assertIn("RETAINED_GRAPH_BODY_SUBSTITUTED",
       b["branch_comparison"]["full_latest_checkpoint_graph_comparison"]["faults"])
 def test_original_branch_matches_retained_graph(self):
    a=self.audit()["all_competing_signed_successor_evidence"][0]
    self.assertTrue(a["branch_comparison"]["full_latest_checkpoint_graph_comparison"][
          "retained_checkpoint_qualified_relative_to_source_owned_evidence"])
 def test_two_competing_receipts_retained(self):
    self.assertEqual(len(self.audit()["all_competing_signed_successor_evidence"]),2)
 def test_mismatched_parent_receipt_rejected(self):
    self.branches[1]["parent_link"]["payload"]["old_checkpoint_sha256"]="f"*64
    self.assertIn("DIFFERENT_PARENT_CHECKPOINT",self.audit()["faults"])
 def test_mismatched_successor_receipt_rejected(self):
    self.branches[1]["parent_link"]["payload"]["new_checkpoint_sha256"]="f"*64
    self.assertIn("SUCCESSOR_RECEIPT_BINDING_INVALID",self.audit()["faults"])
 def test_forged_parent_signature(self):
    self.branches[1]["parent_link"]["old_signature_base64"]="bad"
    self.assertIn("PARENT_ROTATION_SIGNATURE_INVALID",self.audit()["faults"])
 def test_forged_new_signature(self):
    self.branches[1]["parent_link"]["new_signature_base64"]="bad"
    self.assertIn("SUCCESSOR_ROTATION_SIGNATURE_INVALID",self.audit()["faults"])
 def test_forged_second_checkpoint_signature(self):
    self.branches[1]["checkpoint"]["envelope"]["signature_base64"]="bad"
    self.assertIn("GRAPH_CHECKPOINT_SIGNATURE_INVALID",self.audit()["faults"])
 def test_only_one_successor(self):
    self.branches.pop()
    self.assertIn("TWO_SUCCESSOR_BRANCHES_REQUIRED",self.audit()["faults"])
 def test_identical_successor_receipt(self):
    self.branches[1]["checkpoint"]=copy.deepcopy(self.branches[0]["checkpoint"])
    self.branches[1]["parent_link"]=copy.deepcopy(self.branches[0]["parent_link"])
    self.assertIn("DISTINCT_SIGNED_SUCCESSOR_RECEIPTS_REQUIRED",self.audit()["faults"])
 def test_missing_first_synthetic_fork(self):
    self.forks=self.forks[1:]
    self.assertIn("BOTH_COMPLETE_FORK_HISTORIES_REQUIRED",self.audit()["faults"])
 def test_missing_second_synthetic_fork(self):
    self.forks=self.forks[:1]
    self.assertIn("BOTH_COMPLETE_FORK_HISTORIES_REQUIRED",self.audit()["faults"])
 def test_two_branch_fork_readbacks_hold_hash(self):
    r=self.audit()
    self.assertEqual(len(r["retained_complete_branch_fork_readbacks"]),2)
    for item in r["retained_complete_branch_fork_readbacks"]:
        f=item["last_source_owned_fork_readback"]
        self.assertEqual(f["complete_branches_verified"],2)
        self.assertEqual(len(f["forks_retained"]),1)
    self.assertEqual(r["independently_authenticated_witnesses"],0)
    self.assertFalse(r["recovery_authorized"]);self.assertFalse(r["lock_cleared"])
    h=r.pop("evidence_sha256");self.assertEqual(h,gate.digest(r))
if __name__=="__main__":unittest.main()
