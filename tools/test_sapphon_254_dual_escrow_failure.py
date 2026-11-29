#!/usr/bin/env python3
"""SAPPHON-254 — 16 synthetic dual rollback and custodian-failure cases."""
import base64,copy,unittest
import sapphon_254_dual_escrow_failure as m
from test_sapphon_253_total_snapshot_audit import fixture
from test_sapphon_252_nonce_escrow_rollback import manifest,fetch
class Cases(unittest.TestCase):
 def setUp(self):
    self.snap,self.ledger,self.new,self.pin,self.nonce,self.key=fixture()
    self.receipts=[self.new]
    self.manifest=manifest()
 def audit(self,fetcher=fetch):
    return m.assess(self.snap,self.ledger,self.receipts,self.pin,self.nonce,
                    self.manifest,fetcher)
 def test_dual_rollback_exposed(self):
    r=self.audit()
    self.assertTrue(r["double_rollback_exposed"],r["faults"])
    self.assertIn("BOTH_LOCAL_LEDGER_AND_ESCROW_ROLLED_BACK",r["faults"])
 def test_complete_fork_pair_kept(self):
    obs=self.audit()["full_fork_observation"]
    self.assertEqual(obs["complete_branches_verified"],2)
    self.assertEqual(len(obs["forks_retained"]),1)
 def test_no_winner_or_recovery(self):
    r=self.audit()
    self.assertEqual(r["reconciliation"],"NO_WINNER_SELECTED")
    self.assertFalse(r["recovery_authorized"])
    self.assertFalse(r["lock_cleared"])
 def test_zero_independent_witnesses(self):
    self.assertEqual(self.audit()["independently_authenticated_witnesses"],0)
 def test_missing_escrow(self):
    self.receipts=[]
    self.assertIn("EXTERNAL_RECEIPT_INVENTORY_INVALID",self.audit()["faults"])
 def test_unsigned_escrow(self):
    self.new["signature_base64"]=base64.b64encode(bytes(64)).decode()
    self.assertIn("REMOTE_ESCROW_SIGNATURE_INVALID",self.audit()["faults"])
 def test_wrong_escrow_key_pin(self):
    self.pin="f"*64
    self.assertIn("REMOTE_ESCROW_SIGNER_PIN_MISMATCH",self.audit()["faults"])
 def test_escrow_challenge_replay(self):
    self.nonce="f"*64
    self.assertIn("REMOTE_ESCROW_NONCE_NOT_BOUND",self.audit()["faults"])
 def test_duplicate_same_escrow_not_witness(self):
    self.receipts.append(copy.deepcopy(self.new))
    self.assertIn("DUPLICATE_ESCROW_COPY_NOT_WITNESS",self.audit()["faults"])
 def test_contradictory_valid_signed_escrow(self):
    other=copy.deepcopy(self.new)
    other["payload"]["claimed_custodian"]="contradictory-owner-claim"
    other["signature_base64"]=base64.b64encode(self.key.sign(
        m.canon(other["payload"]))).decode()
    self.receipts.append(other)
    self.assertIn("CONTRADICTORY_SIGNED_ESCROW_SAME_EPOCH",self.audit()["faults"])
 def test_different_valid_epoch_also_retained(self):
    second=copy.deepcopy(self.new)
    second["payload"]["claimed_retention_epoch"]=2
    second["signature_base64"]=base64.b64encode(self.key.sign(
        m.canon(second["payload"]))).decode()
    self.receipts.append(second)
    self.assertEqual(self.audit()["remote_receipt_count"],2)
 def test_first_fork_missing(self):
    self.manifest=self.manifest[1:]
    self.assertIn("BOTH_COMPLETE_CONFLICTING_FORKS_REQUIRED",self.audit()["faults"])
 def test_second_fork_missing(self):
    self.manifest=self.manifest[:1]
    self.assertIn("BOTH_COMPLETE_CONFLICTING_FORKS_REQUIRED",self.audit()["faults"])
 def test_remote_storage_unavailable(self):
    def offline(url):raise OSError("custodian unavailable")
    self.assertIn("BOTH_COMPLETE_CONFLICTING_FORKS_REQUIRED",self.audit(offline)["faults"])
 def test_changed_fork_bytes(self):
    def altered(url):
        out=fetch(url)
        out["bytes"]+=b" "
        return out
    self.assertIn("BOTH_COMPLETE_CONFLICTING_FORKS_REQUIRED",self.audit(altered)["faults"])
 def test_deterministic_report_hash(self):
    r=self.audit();h=r.pop("evidence_sha256")
    self.assertEqual(h,m.sha(r))
if __name__=="__main__":unittest.main()
