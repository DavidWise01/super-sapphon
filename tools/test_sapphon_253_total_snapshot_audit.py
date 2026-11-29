#!/usr/bin/env python3
"""SAPPHON-253: 16 total-snapshot provenance, escrow and fork regressions."""
import base64,copy,json,pathlib,unittest
import sapphon_253_total_snapshot_audit as m
from test_sapphon_252_nonce_escrow_rollback import prepare,manifest,fetch

def fixture():
    older,newer,receipt,pin,nonce,key=prepare()
    local_receipt=copy.deepcopy(receipt)
    p=local_receipt["payload"]
    p["ledger_sha256"]=m.digest(older)
    p["row_count"]=len(older["rows"])
    p["ledger_head_sha256"]=older["head_sha256"]
    p["highwaters"]=older["highwaters"]
    p["claimed_retention_epoch"]=0
    p["challenge_nonce"]="1"*64
    local_receipt["signature_base64"]=base64.b64encode(
        key.sign(m.canonical(p))).decode()
    snapshot={"nonce_ledger":older,"escrow_receipt":local_receipt,
              "fork_byte_sha256":{i["id"]:i["expected_byte_sha256"] for i in manifest()},
              "snapshot_sequence":len(older["rows"])}
    return snapshot,newer,receipt,pin,nonce,key
class Tests(unittest.TestCase):
 def setUp(self):
    self.snapshot,self.retained,self.escrow,self.pin,self.nonce,self.key=fixture()
 def audit(self,fetcher=fetch):
    return m.assess(self.snapshot,self.retained,self.escrow,self.pin,
                    self.nonce,manifest(),fetcher)
 def test_whole_restore_detected_against_newer_escrow(self):
    r=self.audit();self.assertTrue(r["whole_snapshot_rollback_exposed"],r["faults"])
 def test_both_fork_bodies_retained(self):
    r=self.audit()
    self.assertEqual(r["predecessor_qualification"]["fork_observation"]["complete_branches_verified"],2)
    self.assertEqual(len(r["predecessor_qualification"]["fork_observation"]["forks_retained"]),1)
 def test_no_recovery_no_winner(self):
    r=self.audit()
    self.assertEqual(r["independently_authenticated_witnesses"],0)
    self.assertFalse(r["recovery_authorized"])
    self.assertEqual(r["reconciliation"],"NO_WINNER_SELECTED")
 def test_valid_snapshot_receipt_binding(self):
    self.assertNotIn("LOCAL_ESCROW_LEDGER_BINDING_MISMATCH",self.audit()["faults"])
 def test_local_snapshot_corrupt(self):
    self.snapshot={}
    self.assertIn("TOTAL_SNAPSHOT_SCHEMA_INVALID",self.audit()["faults"])
 def test_local_fork_removed(self):
    del self.snapshot["fork_byte_sha256"]["branch-beta"]
    self.assertIn("LOCAL_FORK_INVENTORY_INVALID",self.audit()["faults"])
 def test_local_fork_substituted(self):
    self.snapshot["fork_byte_sha256"]["branch-alpha"]="f"*64
    self.assertIn("RESTORED_FORK_BYTES_SUBSTITUTED_OR_MISSING",self.audit()["faults"])
 def test_missing_local_escrow(self):
    self.snapshot["escrow_receipt"]=None
    self.assertIn("LOCAL_ESCROW_MISSING",self.audit()["faults"])
 def test_changed_local_escrow_signature(self):
    self.snapshot["escrow_receipt"]["signature_base64"]=base64.b64encode(bytes(64)).decode()
    self.assertIn("LOCAL_ESCROW_SIGNATURE_INVALID",self.audit()["faults"])
 def test_local_receipt_not_bound_to_ledger(self):
    self.snapshot["escrow_receipt"]["payload"]["ledger_sha256"]="f"*64
    self._resign()
    self.assertIn("LOCAL_ESCROW_LEDGER_BINDING_MISMATCH",self.audit()["faults"])
 def _resign(self):
    env=self.snapshot["escrow_receipt"]
    env["signature_base64"]=base64.b64encode(
      self.key.sign(m.canonical(env["payload"]))).decode()
 def test_snap_row_count_mismatch(self):
    self.snapshot["snapshot_sequence"]=999
    self.assertIn("SNAPSHOT_ROW_COUNT_INCONSISTENT",self.audit()["faults"])
 def test_escrow_epoch_not_advanced(self):
    self.snapshot["escrow_receipt"]["payload"]["claimed_retention_epoch"]=1
    self._resign()
    self.assertIn("ESCROW_EPOCH_NOT_ADVANCED",self.audit()["faults"])
 def test_escrow_nonce_reuse(self):
    self.snapshot["escrow_receipt"]["payload"]["challenge_nonce"]=self.nonce
    self._resign()
    self.assertIn("ESCROW_CHALLENGE_NONCE_REUSED",self.audit()["faults"])
 def test_retained_ledger_mutation(self):
    self.retained["rows"][0]["nonce"]="f"*64
    self.assertIn("RETAINED_ROW_HASH_INVALID",self.audit()["faults"])
 def test_remote_fork_unavailable(self):
    def offline(url):raise OSError("offline")
    self.assertIn("COMPLETE_COMPETING_FORKS_NOT_OBSERVED",self.audit(offline)["faults"])
 def test_complete_evidence_hash(self):
    r=self.audit();h=r.pop("evidence_sha256")
    self.assertEqual(h,m.digest(r))
if __name__=="__main__":unittest.main()
