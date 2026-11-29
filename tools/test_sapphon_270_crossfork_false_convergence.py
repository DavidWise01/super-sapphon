#!/usr/bin/env python3
"""SAPPHON-270: sixteen false reconciliation and permanent conflict tests."""
import copy,unittest
import sapphon_270_crossfork_false_convergence as gate
from test_sapphon_269_checkpoint_reentry import fixture as earlier,ORIGIN,EDGES
from test_sapphon_267_three_checkpoint_chain import make_link
from test_sapphon_252_nonce_escrow_rollback import manifest,fetch
from test_sapphon_268_checkpoint_successor_forks import fixture as older268

def fixture():
    snap,common,branches,latest,link,events,inventory,nonce,stages,rotations,attacks,bkey,newkey,a_hash,b_hash,new_hash=earlier()
    # Recover the separate epoch11A key from its source-owned reference fixture:
    # use same 268 checkpoint construction only after fixture keys are obtained;
    # their randomized keys will not match this specific independent fixture.
    # Instead build 11A signature key by retaining its key in a fresh 268 fixture
    # and rebuild the entire fixture consistently here.
    snap,common,branches,nonce,stages,rotations,attacks,bkey,key9=older268()
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    import base64,hashlib
    from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
    # Replace the source-owned first successor with a new known Ed25519 key,
    # preserving its original graph payload. Re-sign its 9->11 transition.
    akey=Ed25519PrivateKey.generate()
    a=branches[0]["checkpoint"]
    pem=akey.public_key().public_bytes(Encoding.PEM,PublicFormat.SubjectPublicKeyInfo).decode()
    a["envelope"]["public_key_pem"]=pem
    a["key_pin"]=hashlib.sha256(pem.encode()).hexdigest()
    a["envelope"]["signature_base64"]=base64.b64encode(
        akey.sign(gate.canon(a["envelope"]["payload"]))).decode()
    branches[0]["parent_link"]=make_link(common[1],a,key9,akey,nonce)
    # 'common_link' is a link from 7->9 and can be re-used.
    nkey=Ed25519PrivateKey.generate()
    latest=copy.deepcopy(a)
    public=nkey.public_key().public_bytes(Encoding.PEM,PublicFormat.SubjectPublicKeyInfo).decode()
    latest["envelope"]["public_key_pem"]=public
    latest["key_pin"]=hashlib.sha256(public.encode()).hexdigest()
    latest["envelope"]["payload"]["checkpoint_epoch"]=13
    latest["envelope"]["signature_base64"]=base64.b64encode(
        nkey.sign(gate.canon(latest["envelope"]["payload"]))).decode()
    la=make_link(a,latest,akey,nkey,nonce)
    lb=make_link(branches[1]["checkpoint"],latest,bkey,nkey,nonce)
    ah=gate.digest(a["envelope"]);bh=gate.digest(branches[1]["checkpoint"]["envelope"])
    nh=gate.digest(latest["envelope"])
    return snap,common,branches,latest,[la,lb],[ah,bh,nh],nonce,stages,rotations,attacks,ah,bh,nh

class Cases(unittest.TestCase):
 def setUp(self):
    (self.snap,self.common,self.branches,self.latest,self.links,self.inventory,
     self.nonce,self.stages,self.rotations,self.attacks,self.ah,self.bh,self.nh)=fixture()
    self.forks=manifest()
 def audit(self,fetcher=fetch):
    return gate.assess(self.snap,self.common,self.branches,self.latest,
      self.links,self.inventory,self.nonce,self.stages,self.rotations,self.attacks,
      self.forks,ORIGIN,EDGES,fetcher)
 def test_two_epoch11_receipts_retained(self):
    self.assertEqual(set(self.audit()["signed_epoch11_receipt_archive"]),{self.ah,self.bh})
 def test_two_valid_source_owned_links(self):
    r=self.audit();self.assertEqual(set(r["qualified_source_owned_parent_receipts"]),{self.ah,self.bh})
 def test_same_epoch11_conflict_survives(self):
    self.assertIn("HISTORICAL_SIGNED_EQUIVOCATION_SURVIVES_CONVERGENCE",self.audit()["faults"])
 def test_false_reconciliation_blocked(self):
    r=self.audit();self.assertIn("DUAL_SIGNATURES_NOT_RECONCILIATION_AUTHORITY",r["faults"])
    self.assertEqual(r["reconciliation"],"NO_WINNER_SELECTED")
 def test_epoch13_matches_current_graph(self):
    self.assertTrue(self.audit()["source_owned_graph_comparison_at_epoch13"]["retained_checkpoint_qualified_relative_to_source_owned_evidence"])
 def test_both_advertised_history_no_omission(self):
    self.assertEqual(self.audit()["omitted_historical_epoch11_receipts"],[])
 def test_omit_epoch11A(self):
    self.inventory.remove(self.ah)
    self.assertIn("SIGNED_EPOCH11_HISTORY_OMITTED_AT_CONVERGENCE",self.audit()["faults"])
 def test_omit_epoch11B(self):
    self.inventory.remove(self.bh)
    self.assertEqual(self.audit()["omitted_historical_epoch11_receipts"],[self.bh])
 def test_missing_second_parent_link(self):
    self.links.pop()
    self.assertIn("BOTH_EPOCH11_PARENT_LINKS_REQUIRED",self.audit()["faults"])
 def test_substitute_parent_receipt(self):
    self.links[1]["payload"]["old_checkpoint_sha256"]="f"*64
    self.assertIn("UNRECOGNIZED_EPOCH11_PARENT",self.audit()["faults"])
 def test_forged_parent_signature(self):
    self.links[0]["old_signature_base64"]="invalid"
    self.assertIn("CONVERGENCE_PARENT_SIGNATURE_INVALID",self.audit()["faults"])
 def test_forged_epoch13_signature(self):
    self.links[1]["new_signature_base64"]="invalid"
    self.assertIn("CONVERGENCE_SUCCESSOR_SIGNATURE_INVALID",self.audit()["faults"])
 def test_replay_parent_link(self):
    self.links.append(copy.deepcopy(self.links[0]))
    self.assertIn("CONVERGENCE_PARENT_LINK_REPLAY",self.audit()["faults"])
 def test_replace_successor_content(self):
    self.latest["envelope"]["payload"]["ancestry_digest"]="e"*64
    self.assertIn("EPOCH13_GRAPH_CHECKPOINT_SIGNATURE_INVALID",self.audit()["faults"])
 def test_missing_complete_remote_fork(self):
    self.forks=self.forks[:1]
    self.assertIn("BOTH_COMPLETE_SYNTHETIC_FORKS_REQUIRED",self.audit()["faults"])
 def test_full_two_branch_history_and_hold(self):
    r=self.audit()
    self.assertEqual(len(r["complete_competing_predecessor_archive"]["retained_complete_branch_fork_readbacks"]),2)
    for e in r["source_owned_graph_comparison_at_epoch13"]["full_reconstructed_source_owned_graph"]["full_predecessor_evidence"]["all_stage_evidence"]:
        f=e["full_source_audit"]["complete_remote_fork_readback"]
        self.assertEqual(f["complete_branches_verified"],2)
        self.assertEqual(len(f["forks_retained"]),1)
    self.assertEqual(r["independently_authenticated_witnesses"],0)
    self.assertFalse(r["recovery_authorized"]);self.assertFalse(r["lock_cleared"])
    h=r.pop("evidence_sha256");self.assertEqual(h,gate.digest(r))
if __name__=="__main__":unittest.main()
