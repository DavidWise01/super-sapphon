#!/usr/bin/env python3
"""SAPPHON-249: negative-control HTTP escrow provenance and rollback regressions."""
import copy,hashlib,json,pathlib,unittest
import sapphon_249_escrow_ancestry_audit as m
from test_sapphon_247_signed_escrow_parity import state_at
ROOT=pathlib.Path(__file__).resolve().parent.parent/"qualification"

def targets():
    return json.loads((ROOT/"sapphon-249-escrow-targets.json").read_text())
def fork_manifest():
    return json.loads((ROOT/"sapphon-241-remote-manifest.json").read_text())
def receipt(n):
    return json.loads((ROOT/("sapphon-249-escrow-"+str(n)+".json")).read_text())
def snapshot():
    return {"local_state":state_at(0),"local_escrow_receipt":receipt(0)}
def fetch(url):
    path=url.split("?",1)[0].rsplit("/",1)[-1]
    return {"status":200,"bytes":(ROOT/path).read_bytes()}

class Tests(unittest.TestCase):
 def setUp(self):
    self.targets=targets();self.snapshot=snapshot();self.forks=fork_manifest()
 def audit(self,fetcher=fetch):
    return m.assess(self.targets,self.snapshot,self.forks,fetcher)
 def test_all_three_https_responses_parsed(self):
    r=self.audit();self.assertEqual(r["verified_receipts"],3)
    self.assertEqual(len(r["escrow_acquisitions"]),3)
 def test_whole_state_rollback_visible(self):
    r=self.audit()
    self.assertIn("WHOLE_SNAPSHOT_BEHIND_REMOTE_ESCROW",r["faults"])
    self.assertTrue(r["whole_state_comparison"]["whole_snapshot_rollback_observed"])
 def test_stale_escrow_replay_detected(self):
    self.assertIn("STALE_ESCROW_REPLAY_DETECTED",self.audit()["faults"])
 def test_duplicate_receipt_not_a_witness(self):
    r=self.audit()
    self.assertIn("DUPLICATE_RECEIPT_ACROSS_ENDPOINTS",r["faults"])
    self.assertEqual(len(r["signer_fingerprint_groups"]),1)
 def test_three_labels_one_ancestry(self):
    r=self.audit()
    self.assertEqual(len(r["declared_ancestry_groups"]),1)
    self.assertEqual(r["independently_authenticated_witnesses"],0)
 def test_both_fork_histories_preserved(self):
    r=self.audit()["whole_state_comparison"]["full_fork_readback"]
    self.assertEqual(r["complete_branches_verified"],2)
    self.assertEqual(len(r["forks_retained"]),1)
 def test_no_recovery_even_on_verified_receipts(self):
    r=self.audit()
    self.assertFalse(r["recovery_authorized"])
    self.assertFalse(r["lock_cleared"])
 def test_exact_immutable_receipt_byte_pins(self):
    for row in self.targets:
        actual=fetch(row["url"])["bytes"]
        self.assertEqual(hashlib.sha256(actual).hexdigest(),row["expected_byte_sha256"])
 def test_bad_byte_pin_detected(self):
    self.targets[1]["expected_byte_sha256"]="0"*64
    self.assertIn("ESCROW_BYTE_PIN_MISMATCH",self.audit()["faults"])
 def test_bad_key_pin_detected(self):
    self.targets[1]["signer_key_sha256"]="f"*64
    self.assertIn("ESCROW_KEY_PIN_MISMATCH",self.audit()["faults"])
 def test_wrong_declared_epoch_detected(self):
    self.targets[1]["claimed_restart_epoch"]=99
    self.assertIn("DECLARED_RESTART_SEQUENCE_MISMATCH",self.audit()["faults"])
 def test_remote_offline_retains_hold(self):
    def offline(url):raise OSError("offline")
    x=self.audit(offline)
    self.assertIn("NO_VERIFIABLE_REMOTE_ESCROW",x["faults"])
    self.assertFalse(x["recovery_authorized"])
 def test_edited_receipt_bytes_detected(self):
    def tamper(url):
        original=fetch(url)["bytes"]
        return {"status":200,"bytes":original+b" "}
    self.assertIn("ESCROW_BYTE_PIN_MISMATCH",self.audit(tamper)["faults"])
 def test_invalid_target_inventory(self):
    self.targets=[]
    self.assertIn("TARGET_INVENTORY_INVALID",self.audit()["faults"])
 def test_missing_fork_readback_detected(self):
    def missing_forks(url):
        if "sapphon-241" in url:raise OSError("fork unavailable")
        return fetch(url)
    self.assertIn("COMPLETE_FORK_BYTE_PARITY_UNVERIFIED",self.audit(missing_forks)["faults"])
 def test_report_sha_integrity(self):
    r=self.audit();h=r.pop("evidence_sha256")
    self.assertEqual(m.sha(r),h)
if __name__=="__main__":unittest.main()
