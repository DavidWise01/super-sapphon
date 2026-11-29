#!/usr/bin/env python3
"""SAPPHON-261: 16 dual-successor signer rotation and history tests."""
import base64,copy,unittest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
import sapphon_261_branching_rotation as audit
from test_sapphon_259_rotation_ancestry import fixture as fixture259
from test_sapphon_252_nonce_escrow_rollback import manifest,fetch
from sapphon_259_rotation_ancestry import SCHEMA as ROTATION_SCHEMA

ORIGIN="source-owner-negative-control"
B="source-owner-renamed-successor"
C="source-owner-alternate-successor"
def make():
    stages,rotations,nonce,oldkey,firstkey=fixture259()
    predecessor=stages[1][0]
    candidate=copy.deepcopy(stages[2][0])
    secondkey=Ed25519PrivateKey.generate()
    public=secondkey.public_key().public_bytes(Encoding.PEM,PublicFormat.SubjectPublicKeyInfo).decode()
    candidate["custodian_id"]=C
    candidate["receipt"]["payload"]["claimed_custodian"]=C
    candidate["receipt"]["payload"]["ledger_sha256"]="e"*64
    candidate["receipt"]["public_key_pem"]=public
    candidate["key_pin"]=audit.hashlib.sha256(public.encode()).hexdigest()
    candidate["receipt"]["signature_base64"]=base64.b64encode(
       secondkey.sign(audit.canonical(candidate["receipt"]["payload"]))).decode()
    stages.append([candidate])
    body={"schema":ROTATION_SCHEMA,"old_custodian_id":ORIGIN,"new_custodian_id":C,
          "old_receipt_sha256":audit.digest(predecessor["receipt"]),
          "new_receipt_sha256":audit.digest(candidate["receipt"]),
          "new_escrow_epoch":2,
          "source_ancestry_root":predecessor["claimed_ancestry_root"]}
    rotation={"payload":body,
      "old_public_key_pem":predecessor["receipt"]["public_key_pem"],
      "new_public_key_pem":public,
      "old_signature_base64":base64.b64encode(oldkey.sign(audit.canonical(body))).decode(),
      "new_signature_base64":base64.b64encode(secondkey.sign(audit.canonical(body))).decode()}
    rotations.append(rotation)
    return stages,rotations,nonce,oldkey,firstkey,secondkey

class Cases(unittest.TestCase):
 def setUp(self):
    self.stages,self.rotations,self.nonce,*self.keys=make()
    self.forks=manifest()
 def run_audit(self,fetcher=fetch):
    return audit.assess(self.stages,self.rotations,self.nonce,self.forks,ORIGIN,fetcher)
 def test_two_qualified_successors(self):
    r=self.run_audit()
    self.assertEqual(set(r["competing_successor_receipts_retained"]),{B,C})
    self.assertEqual(set(r["qualified_source_owned_rotation_graph"][ORIGIN]),{B,C})
 def test_conflicting_successors_preserved(self):
    self.assertIn("COMPETING_SIGNED_SUCCESSOR_STATES",self.run_audit()["faults"])
 def test_no_branch_winner(self):
    r=self.run_audit()
    self.assertEqual(r["reconciliation"],"NO_WINNER_SELECTED")
    self.assertFalse(r["recovery_authorized"])
 def test_original_conflict_retained(self):
    self.assertEqual(len(self.run_audit()["inherited_historical_equivocation"]),1)
 def test_both_successors_inherit_taint(self):
    r=self.run_audit()
    self.assertTrue(all(v["inherits_ancestral_equivocation"] for v in r["competing_successor_receipts_retained"].values()))
 def test_second_old_signature_forged(self):
    self.rotations[1]["old_signature_base64"]="bad"
    self.assertIn("OLD_SIGNER_ROTATION_SIGNATURE_INVALID",self.run_audit()["faults"])
 def test_second_new_signature_forged(self):
    self.rotations[1]["new_signature_base64"]="bad"
    self.assertIn("NEW_SIGNER_ROTATION_SIGNATURE_INVALID",self.run_audit()["faults"])
 def test_second_rotation_missing(self):
    self.rotations=self.rotations[:1]
    self.assertIn("TWO_QUALIFIED_SUCCESSORS_REQUIRED",self.run_audit()["faults"])
 def test_second_claim_not_observed(self):
    self.stages=self.stages[:3]
    self.assertIn("ROTATION_ENDPOINT_RECEIPT_MISSING",self.run_audit()["faults"])
 def test_second_receipt_digest_changed(self):
    self.rotations[1]["payload"]["new_receipt_sha256"]="f"*64
    self.assertIn("NEW_SIGNER_ROTATION_SIGNATURE_INVALID",self.run_audit()["faults"])
 def test_rotation_declared_root_changed(self):
    self.rotations[1]["payload"]["source_ancestry_root"]="other-owner"
    self.assertIn("OLD_SIGNER_ROTATION_SIGNATURE_INVALID",self.run_audit()["faults"])
 def test_duplicate_edge_replay(self):
    self.rotations.append(copy.deepcopy(self.rotations[1]))
    self.assertIn("ROTATION_DECLARATION_REPLAY",self.run_audit()["faults"])
 def test_first_fork_missing(self):
    self.forks=self.forks[1:]
    self.assertIn("BOTH_COMPLETE_HISTORICAL_FORKS_REQUIRED",self.run_audit()["faults"])
 def test_second_fork_missing(self):
    self.forks=self.forks[:1]
    self.assertIn("BOTH_COMPLETE_HISTORICAL_FORKS_REQUIRED",self.run_audit()["faults"])
 def test_independent_custodians_zero_and_complete_forks(self):
    r=self.run_audit()
    self.assertEqual(r["independently_authenticated_witnesses"],0)
    self.assertFalse(r["lock_cleared"])
    for stage in r["original_qualification_retained"]["all_stage_evidence"]:
      evidence=stage["full_source_audit"]["complete_remote_fork_readback"]
      self.assertEqual(evidence["complete_branches_verified"],2)
      self.assertEqual(len(evidence["forks_retained"]),1)
 def test_hash_reproducible(self):
    r=self.run_audit()
    h=r.pop("evidence_sha256")
    self.assertEqual(h,audit.digest(r))
if __name__=="__main__":unittest.main()
