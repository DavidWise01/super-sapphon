#!/usr/bin/env python3
"""SAPPHON-262: 16 signed B/C -> D multi-parent ancestry and fork tests."""
import base64,copy,unittest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
import sapphon_262_multiparent_merge as gate
from test_sapphon_261_branching_rotation import make as previous,ORIGIN,B,C
from test_sapphon_252_nonce_escrow_rollback import manifest,fetch
from sapphon_259_rotation_ancestry import SCHEMA as ROTATION_SCHEMA
D="source-owner-merged-successor-D"
def fixture():
    stages,rotations,nonce,akey,bkey,ckey=previous()
    newkey=Ed25519PrivateKey.generate()
    public=newkey.public_key().public_bytes(Encoding.PEM,PublicFormat.SubjectPublicKeyInfo).decode()
    successor=copy.deepcopy(stages[-1][0])
    successor["custodian_id"]=D
    successor["receipt"]["payload"]["claimed_custodian"]=D
    successor["receipt"]["payload"]["claimed_retention_epoch"]=3
    successor["receipt"]["payload"]["row_count"]=8
    successor["advertised_sequence"]=8
    successor["receipt"]["public_key_pem"]=public
    successor["key_pin"]=gate.hashlib.sha256(public.encode()).hexdigest()
    successor["receipt"]["signature_base64"]=base64.b64encode(
        newkey.sign(gate.canonical(successor["receipt"]["payload"]))).decode()
    stages.append([successor])
    for parent,key,index in ((B,bkey,2),(C,ckey,3)):
        old=stages[index][0]
        body={"schema":ROTATION_SCHEMA,
          "old_custodian_id":parent,"new_custodian_id":D,
          "old_receipt_sha256":gate.digest(old["receipt"]),
          "new_receipt_sha256":gate.digest(successor["receipt"]),
          "new_escrow_epoch":3,
          "source_ancestry_root":old["claimed_ancestry_root"]}
        rotations.append({"payload":body,
          "old_public_key_pem":old["receipt"]["public_key_pem"],
          "new_public_key_pem":public,
          "old_signature_base64":base64.b64encode(key.sign(gate.canonical(body))).decode(),
          "new_signature_base64":base64.b64encode(newkey.sign(gate.canonical(body))).decode()})
    return stages,rotations,nonce,akey,bkey,ckey,newkey

class Tests(unittest.TestCase):
 def setUp(self):
    self.stages,self.rotations,self.nonce,*self.keys=fixture()
    self.forks=manifest();self.parents=[B,C];self.origin=ORIGIN;self.child=D
 def audit(self,fetcher=fetch):
    return gate.assess(self.stages,self.rotations,self.nonce,self.forks,
                      self.origin,self.parents,self.child,fetcher)
 def test_two_signed_parents_retained(self):
    r=self.audit()
    self.assertEqual(set(r["qualified_parent_multimap"][D]),{B,C})
 def test_complete_D_ancestry(self):
    self.assertEqual(set(self.audit()["merged_successor_ancestors"]),{ORIGIN,B,C})
 def test_original_equivocation_retained(self):
    self.assertEqual(len(self.audit()["original_equivocations_retained"]),1)
 def test_all_four_labels_inherit_taint(self):
    r=self.audit();self.assertEqual(len(r["every_claimed_ancestry_taint"]),4)
    self.assertTrue(all(x["inherits_original_conflict"] for x in r["every_claimed_ancestry_taint"].values()))
 def test_no_fork_winner(self):
    r=self.audit();self.assertEqual(r["reconciliation"],"NO_WINNER_SELECTED")
    self.assertFalse(r["recovery_authorized"])
 def test_no_independent_witness(self):
    self.assertEqual(self.audit()["independently_authenticated_witnesses"],0)
 def test_B_to_D_missing(self):
    self.rotations.pop(2)
    self.assertIn("COMPETING_PARENT_EDGE_MISSING_OR_UNEXPECTED",self.audit()["faults"])
 def test_C_to_D_missing(self):
    self.rotations.pop()
    self.assertIn("MULTIPARENT_MERGE_UNQUALIFIED",self.audit()["faults"])
 def test_forged_B_signature(self):
    self.rotations[2]["old_signature_base64"]="invalid"
    self.assertIn("OLD_SIGNER_ROTATION_SIGNATURE_INVALID",self.audit()["faults"])
 def test_forged_C_signature(self):
    self.rotations[3]["new_signature_base64"]="invalid"
    self.assertIn("NEW_SIGNER_ROTATION_SIGNATURE_INVALID",self.audit()["faults"])
 def test_duplicate_parent_edge(self):
    self.rotations.append(copy.deepcopy(self.rotations[3]))
    self.assertIn("REPLAYED_ROTATION_EDGE",self.audit()["faults"])
 def test_wrong_D_receipt_pin(self):
    self.rotations[3]["payload"]["new_receipt_sha256"]="f"*64
    self.assertIn("ROTATION_RECEIPT_BINDING_INVALID",self.audit()["faults"])
 def test_fake_extra_parent(self):
    self.parents=["fake-custodian",C]
    self.assertIn("COMPETING_PARENT_EDGE_MISSING_OR_UNEXPECTED",self.audit()["faults"])
 def test_missing_fork_A(self):
    self.forks=self.forks[1:]
    self.assertIn("BOTH_COMPLETE_FORK_HISTORIES_REQUIRED",self.audit()["faults"])
 def test_missing_fork_B(self):
    self.forks=self.forks[:1]
    self.assertIn("BOTH_COMPLETE_FORK_HISTORIES_REQUIRED",self.audit()["faults"])
 def test_full_fork_readback_and_hash(self):
    r=self.audit()
    for s in r["full_predecessor_qualification"]["all_stage_evidence"]:
      f=s["full_source_audit"]["complete_remote_fork_readback"]
      self.assertEqual(f["complete_branches_verified"],2)
      self.assertEqual(len(f["forks_retained"]),1)
    h=r.pop("evidence_sha256")
    self.assertEqual(h,gate.digest(r))
if __name__=="__main__":unittest.main()
