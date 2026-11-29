#!/usr/bin/env python3
"""SAPPHON-260: sixteen synthetic chained identity and fork conservation cases."""
import base64,copy,unittest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
import sapphon_260_transitive_rotation as audit
from test_sapphon_259_rotation_ancestry import fixture as phase259
from test_sapphon_252_nonce_escrow_rollback import manifest,fetch

def make():
    stages,rotations,nonce,oldkey,middlekey=phase259()
    parent=stages[-1][0]
    finalkey=Ed25519PrivateKey.generate()
    public=finalkey.public_key().public_bytes(Encoding.PEM,PublicFormat.SubjectPublicKeyInfo).decode()
    child=copy.deepcopy(parent)
    child["custodian_id"]="source-owner-successor-C"
    child["receipt"]["payload"]["claimed_custodian"]=child["custodian_id"]
    child["receipt"]["payload"]["claimed_retention_epoch"]=3
    child["receipt"]["payload"]["row_count"]=8
    child["advertised_sequence"]=8
    child["receipt"]["public_key_pem"]=public
    child["key_pin"]=audit.hashlib.sha256(public.encode()).hexdigest()
    child["receipt"]["signature_base64"]=base64.b64encode(finalkey.sign(
        audit.canonical(child["receipt"]["payload"]))).decode()
    stages.append([child])
    body={"schema":"sapphon-259-custody-rotation-v1",
          "old_custodian_id":parent["custodian_id"],
          "new_custodian_id":child["custodian_id"],
          "old_receipt_sha256":audit.digest(parent["receipt"]),
          "new_receipt_sha256":audit.digest(child["receipt"]),
          "new_escrow_epoch":3,
          "source_ancestry_root":parent["claimed_ancestry_root"]}
    # Schema marker must match the SAPPHON-259 authoritative rotation schema.
    body["schema"]="sapphon-259-custody-rotation-v1"
    from sapphon_259_rotation_ancestry import SCHEMA as rotation_schema
    body["schema"]=rotation_schema
    rotation={"payload":body,
       "old_public_key_pem":parent["receipt"]["public_key_pem"],
       "new_public_key_pem":public,
       "old_signature_base64":base64.b64encode(middlekey.sign(audit.canonical(body))).decode(),
       "new_signature_base64":base64.b64encode(finalkey.sign(audit.canonical(body))).decode()}
    rotations.append(rotation)
    path=["source-owner-negative-control","source-owner-renamed-successor",
          "source-owner-successor-C"]
    return stages,rotations,nonce,path,oldkey,middlekey,finalkey

class Cases(unittest.TestCase):
 def setUp(self):
    self.stages,self.rotations,self.nonce,self.path,*self.keys=make()
    self.forks=manifest()
 def check(self,fetcher=fetch):
    return audit.assess(self.stages,self.rotations,self.nonce,self.forks,self.path,fetcher)
 def test_both_dual_signed_hops(self):
    x=self.check()
    self.assertEqual(len(x["cryptographically_linked_source_owned_lineage"]),2)
    self.assertTrue(all(e["cryptographically_qualified"] for e in x["rotation_edges_retained"]),x["faults"])
 def test_original_conflict_survives(self):
    self.assertEqual(len(self.check()["original_historical_contradictions_retained"]),1)
 def test_transitive_conflict_at_successor_c(self):
    self.assertTrue(self.check()["transitive_historical_taint"]["source-owner-successor-C"])
 def test_three_names_tainted(self):
    self.assertEqual(sum(self.check()["transitive_historical_taint"].values()),3)
 def test_wrong_second_old_signature(self):
    self.rotations[1]["old_signature_base64"]="bad"
    self.assertIn("OLD_SIGNER_ROTATION_SIGNATURE_INVALID",self.check()["faults"])
 def test_wrong_second_new_signature(self):
    self.rotations[1]["new_signature_base64"]="bad"
    self.assertIn("NEW_SIGNER_ROTATION_SIGNATURE_INVALID",self.check()["faults"])
 def test_missing_second_link(self):
    self.rotations=self.rotations[:1]
    self.assertIn("MISSING_ROTATION_LINK",self.check()["faults"])
 def test_disconnected_path(self):
    self.path[1]="unrelated-identity"
    self.assertIn("REQUIRED_ROTATION_LINK_MISSING",self.check()["faults"])
 def test_rotation_replay(self):
    self.rotations.append(copy.deepcopy(self.rotations[1]))
    self.assertIn("ROTATION_DECLARATION_REPLAY",self.check()["faults"])
 def test_forged_new_receipt_digest(self):
    self.rotations[1]["payload"]["new_receipt_sha256"]="f"*64
    self.assertIn("NEW_SIGNER_ROTATION_SIGNATURE_INVALID",self.check()["faults"])
 def test_same_key_false_boundary(self):
    self.rotations[1]["new_public_key_pem"]=self.rotations[1]["old_public_key_pem"]
    self.assertIn("ROTATION_KEY_ANCESTRY_MISMATCH",self.check()["faults"])
 def test_new_label_without_observation(self):
    self.stages=self.stages[:3]
    self.assertIn("ROTATION_ENDPOINT_RECEIPT_MISSING",self.check()["faults"])
 def test_missing_first_fork(self):
    self.forks=self.forks[1:]
    self.assertIn("BOTH_COMPLETE_FORK_HISTORIES_REQUIRED",self.check()["faults"])
 def test_missing_second_fork(self):
    self.forks=self.forks[:1]
    self.assertIn("BOTH_COMPLETE_FORK_HISTORIES_REQUIRED",self.check()["faults"])
 def test_complete_history_and_hold(self):
    x=self.check()
    self.assertEqual(x["independently_authenticated_witnesses"],0)
    self.assertFalse(x["recovery_authorized"])
    self.assertFalse(x["lock_cleared"])
    for stage in x["predecessor_assessment_retained"]["all_stage_evidence"]:
      read=stage["full_source_audit"]["complete_remote_fork_readback"]
      self.assertEqual(read["complete_branches_verified"],2)
      self.assertEqual(len(read["forks_retained"]),1)
 def test_evidence_digest(self):
    x=self.check();h=x.pop("evidence_sha256")
    self.assertEqual(h,audit.digest(x))
if __name__=="__main__":unittest.main()
