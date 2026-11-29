#!/usr/bin/env python3
"""SAPPHON-269: 16 branch re-entry, epoch13 omission, signed continuity tests."""
import base64,copy,hashlib,unittest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
import sapphon_269_checkpoint_reentry as gate
from test_sapphon_268_checkpoint_successor_forks import fixture as previous,ORIGIN,EDGES
from test_sapphon_267_three_checkpoint_chain import make_link
from test_sapphon_252_nonce_escrow_rollback import manifest,fetch

def fixture():
    snap,common,branches,nonce,stages,rotations,attacks,bkey,_=previous()
    a=branches[0]["checkpoint"];b=branches[1]["checkpoint"]
    successor_key=Ed25519PrivateKey.generate()
    newer=copy.deepcopy(a)
    public=successor_key.public_key().public_bytes(
        Encoding.PEM,PublicFormat.SubjectPublicKeyInfo).decode()
    newer["envelope"]["public_key_pem"]=public
    newer["key_pin"]=hashlib.sha256(public.encode()).hexdigest()
    newer["envelope"]["payload"]["checkpoint_epoch"]=13
    newer["envelope"]["signature_base64"]=base64.b64encode(
       successor_key.sign(gate.canon(newer["envelope"]["payload"]))).decode()
    link=make_link(b,newer,bkey,successor_key,nonce)
    a_hash=gate.digest(a["envelope"]);b_hash=gate.digest(b["envelope"])
    n_hash=gate.digest(newer["envelope"])
    events=[{"claimed_epoch":11,"receipt_sha256":a_hash},
            {"claimed_epoch":11,"receipt_sha256":b_hash},
            {"claimed_epoch":11,"receipt_sha256":a_hash},
            {"claimed_epoch":13,"receipt_sha256":n_hash}]
    advertised=[b_hash,n_hash]
    return (snap,common,branches,newer,link,events,advertised,nonce,
             stages,rotations,attacks,bkey,successor_key,a_hash,b_hash,n_hash)

class Cases(unittest.TestCase):
 def setUp(self):
    (self.snap,self.common,self.branches,self.newer,self.link,self.events,
     self.inventory,self.nonce,self.stages,self.rotations,self.attacks,
     self.bkey,self.newkey,self.a_hash,self.b_hash,self.n_hash)=fixture()
    self.forks=manifest()
 def audit(self,fetcher=fetch):
    return gate.assess(self.snap,self.common,self.branches,self.newer,self.link,
       self.events,self.inventory,self.nonce,self.stages,self.rotations,
       self.attacks,self.forks,ORIGIN,EDGES,fetcher)
 def test_two_conflicting_11_receipts_retained(self):
    self.assertEqual(len(self.audit()["historical_epoch11_receipt_archive"]),2)
 def test_epoch11_reentry_detected(self):
    self.assertIn("HISTORICAL_SIGNED_RECEIPT_REENTRY",self.audit()["faults"])
 def test_epoch13_signature_and_continuity(self):
    self.assertTrue(self.audit()["epoch13_parent_qualified_source_owned_only"])
 def test_omitted_branch_reported(self):
    r=self.audit()
    self.assertEqual(r["omitted_historical_epoch11_branches"],[self.a_hash])
 def test_no_fork_winner(self):
    self.assertEqual(self.audit()["reconciliation"],"NO_WINNER_SELECTED")
 def test_ep13_does_not_erase_conflict(self):
    self.assertIn("SAME_EPOCH_SIGNED_GRAPH_EQUIVOCATION",self.audit()["faults"])
 def test_full_advertised_inventory_no_omission(self):
    self.inventory.insert(0,self.a_hash)
    self.assertNotIn("HISTORICAL_EPOCH11_BRANCH_OMITTED_FROM_ADVANCE",self.audit()["faults"])
 def test_unknown_advertised_receipt(self):
    self.inventory.append("f"*64)
    self.assertIn("UNKNOWN_ADVERTISED_RECEIPT_INVENTORY",self.audit()["faults"])
 def test_duplicate_inventory(self):
    self.inventory.append(self.b_hash)
    self.assertIn("ADVERTISED_HISTORY_DUPLICATE",self.audit()["faults"])
 def test_parent_receipt_substituted(self):
    self.link["payload"]["old_checkpoint_sha256"]="f"*64
    self.assertIn("EPOCH13_PARENT_EPOCH11_RECEIPT_UNKNOWN",self.audit()["faults"])
 def test_parent_signature_forgery(self):
    self.link["old_signature_base64"]="bad"
    self.assertIn("EPOCH13_PARENT_SIGNATURE_INVALID",self.audit()["faults"])
 def test_successor_signature_forgery(self):
    self.link["new_signature_base64"]="bad"
    self.assertIn("EPOCH13_SUCCESSOR_SIGNATURE_INVALID",self.audit()["faults"])
 def test_epoch13_checkpoint_signature_forgery(self):
    self.newer["envelope"]["signature_base64"]="bad"
    self.assertIn("EPOCH13_GRAPH_CHECKPOINT_SIGNATURE_INVALID",self.audit()["faults"])
 def test_missing_reentry_event(self):
    self.events.pop(2)
    self.assertIn("HISTORICAL_REENTRY_NOT_DEMONSTRATED",self.audit()["faults"])
 def test_missing_fork(self):
    self.forks=self.forks[:1]
    self.assertIn("BOTH_COMPLETE_HISTORICAL_FORKS_REQUIRED",self.audit()["faults"])
 def test_source_owned_both_forks_hold_hash(self):
    r=self.audit()
    self.assertEqual(len(r["full_competing_epoch11_qualification"]["retained_complete_branch_fork_readbacks"]),2)
    q=r["latest_complete_source_owned_graph_comparison"]
    for stage in q["full_reconstructed_source_owned_graph"]["full_predecessor_evidence"]["all_stage_evidence"]:
        f=stage["full_source_audit"]["complete_remote_fork_readback"]
        self.assertEqual(f["complete_branches_verified"],2)
        self.assertEqual(len(f["forks_retained"]),1)
    self.assertEqual(r["independently_authenticated_witnesses"],0)
    self.assertFalse(r["recovery_authorized"])
    self.assertFalse(r["lock_cleared"])
    h=r.pop("evidence_sha256");self.assertEqual(h,gate.digest(r))
if __name__=="__main__":unittest.main()
