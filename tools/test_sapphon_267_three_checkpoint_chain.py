#!/usr/bin/env python3
"""SAPPHON-267: 16 three-epoch continuity and missing retention tests."""
import base64,copy,hashlib,unittest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
import sapphon_267_three_checkpoint_chain as gate
from test_sapphon_266_dual_graph_checkpoint_rollback import fixture as older
from test_sapphon_265_graph_snapshot_rollback import ORIGIN,EDGES,E,F,G
from test_sapphon_252_nonce_escrow_rollback import manifest,fetch

EPOCHS=[7,9,11]
def pem(key):return key.public_key().public_bytes(
    Encoding.PEM,PublicFormat.SubjectPublicKeyInfo).decode()
def make_link(old,new,oldkey,newkey,nonce,root="source-owned-synthetic"):
    a=old["envelope"];b=new["envelope"]
    p={"schema":gate.continuity.SCHEMA,"challenge_nonce":nonce,
       "old_checkpoint_sha256":gate.digest(a),"new_checkpoint_sha256":gate.digest(b),
       "old_signer_pin":old["key_pin"],"new_signer_pin":new["key_pin"],
       "old_epoch":a["payload"]["checkpoint_epoch"],
       "new_epoch":b["payload"]["checkpoint_epoch"],
       "source_ancestry_claim":root}
    return {"payload":p,
        "old_signature_base64":base64.b64encode(oldkey.sign(gate.canon(p))).decode(),
        "new_signature_base64":base64.b64encode(newkey.sign(gate.canon(p))).decode()}
def fixture():
    snap,old,nine,first,oldpin,ninepin,nonce,oldkey,ninekey,stages,rotations,attacks=older()
    last=copy.deepcopy(nine)
    lastkey=Ed25519PrivateKey.generate()
    last["public_key_pem"]=pem(lastkey)
    last["payload"]["checkpoint_epoch"]=11
    last["signature_base64"]=base64.b64encode(lastkey.sign(
        gate.canon(last["payload"]))).decode()
    checkpoint7={"envelope":old,"key_pin":oldpin}
    checkpoint9={"envelope":nine,"key_pin":ninepin}
    checkpoint11={"envelope":last,"key_pin":hashlib.sha256(pem(lastkey).encode()).hexdigest()}
    link7to9=make_link(checkpoint7,checkpoint9,oldkey,ninekey,nonce)
    link9to11=make_link(checkpoint9,checkpoint11,ninekey,lastkey,nonce)
    return snap,[checkpoint7,checkpoint9,checkpoint11],[link7to9,link9to11],nonce,           oldkey,ninekey,lastkey,stages,rotations,attacks

class Cases(unittest.TestCase):
 def setUp(self):
    (self.snap,self.checkpoints,self.links,self.nonce,self.key7,self.key9,
     self.key11,self.stages,self.rotations,self.attacks)=fixture()
    self.forks=manifest()
 def audit(self,fetcher=fetch):
    return gate.assess(self.snap,self.checkpoints,self.links,EPOCHS,self.nonce,
       self.stages,self.rotations,self.attacks,self.forks,ORIGIN,EDGES,fetcher)
 def test_full_three_checkpoint_chain_qualified(self):
    self.assertTrue(self.audit()["complete_source_owned_checkpoint_chain_qualified"])
 def test_two_adjacent_valid_signed_links(self):
    self.assertEqual(self.audit()["observed_valid_continuity_edges"],[[7,9],[9,11]])
 def test_dropped_middle_checkpoint(self):
    self.checkpoints.pop(1)
    r=self.audit()
    self.assertTrue(r["intermediate_checkpoint_missing"])
    self.assertIn("INTERMEDIATE_CHECKPOINT_RETENTION_LOST",r["faults"])
    self.assertFalse(r["complete_source_owned_checkpoint_chain_qualified"])
 def test_endpoint_signatures_do_not_replace_middle(self):
    self.checkpoints.pop(1)
    r=self.audit()
    self.assertEqual(len([x for x in r["all_supplied_signed_checkpoints"] if x["signature_qualified"]]),2)
    self.assertIn("CONTINUITY_REFERENCED_CHECKPOINT_MISSING",r["faults"])
 def test_missing_first_continuity_link(self):
    self.links.pop(0)
    self.assertIn("COMPLETE_SIGNED_CHECKPOINT_CHAIN_MISSING",self.audit()["faults"])
 def test_missing_second_continuity_link(self):
    self.links.pop()
    self.assertIn("COMPLETE_SIGNED_CHECKPOINT_CHAIN_MISSING",self.audit()["faults"])
 def test_skip_epoch_attack(self):
    self.links.append(make_link(self.checkpoints[0],self.checkpoints[2],self.key7,self.key11,self.nonce))
    self.assertIn("UNEXPECTED_OR_SKIP_EPOCH_TRANSITION",self.audit()["faults"])
 def test_tampered_middle_checkpoint_signature(self):
    self.checkpoints[1]["envelope"]["signature_base64"]="bad"
    self.assertIn("GRAPH_CHECKPOINT_SIGNATURE_INVALID",self.audit()["faults"])
 def test_tampered_latest_checkpoint_signature(self):
    self.checkpoints[2]["envelope"]["signature_base64"]="bad"
    self.assertIn("LATEST_SIGNED_GRAPH_REFERENCE_UNAVAILABLE",self.audit()["faults"])
 def test_forged_first_link_old_signature(self):
    self.links[0]["old_signature_base64"]="bad"
    self.assertIn("CONTINUITY_OLD_SIGNATURE_INVALID",self.audit()["faults"])
 def test_forged_second_link_new_signature(self):
    self.links[1]["new_signature_base64"]="bad"
    self.assertIn("CONTINUITY_NEW_SIGNATURE_INVALID",self.audit()["faults"])
 def test_duplicate_middle_checkpoint(self):
    self.checkpoints.append(copy.deepcopy(self.checkpoints[1]))
    self.assertIn("DUPLICATE_EPOCH_CHECKPOINT",self.audit()["faults"])
 def test_replay_first_continuity(self):
    self.links.append(copy.deepcopy(self.links[0]))
    self.assertIn("CONTINUITY_EDGE_REPLAY",self.audit()["faults"])
 def test_graph_edges_missing_from_restored_snapshot(self):
    r=self.audit()
    self.assertEqual(set(map(tuple,r["missing_historical_graph_edges"])),{(E,G),(F,G)})
 def test_historical_conflict_and_receipt_retained_against_rollback(self):
    r=self.audit()
    self.assertEqual(len(r["missing_historical_conflicts"]),1)
    self.assertIn(G,r["missing_signed_receipts"])
 def test_full_forks_hold_and_digest(self):
    r=self.audit()
    comparison=r["full_latest_checkpoint_graph_comparison"]
    self.assertIsNotNone(comparison)
    for stage in comparison["full_reconstructed_source_owned_graph"]["full_predecessor_evidence"]["all_stage_evidence"]:
        f=stage["full_source_audit"]["complete_remote_fork_readback"]
        self.assertEqual(f["complete_branches_verified"],2)
        self.assertEqual(len(f["forks_retained"]),1)
    self.assertEqual(r["independently_authenticated_witnesses"],0)
    self.assertFalse(r["recovery_authorized"])
    self.assertFalse(r["lock_cleared"])
    h=r.pop("evidence_sha256");self.assertEqual(h,gate.digest(r))
if __name__=="__main__":unittest.main()
