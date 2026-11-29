#!/usr/bin/env python3
"""SAPPHON-248 whole-state rollback, signed escrow readback, fork retention tests."""
import base64,copy,unittest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import sapphon_248_whole_state_escrow as m
from test_sapphon_247_signed_escrow_parity import make_receipt,manifest,state_at,fetch

def fixture():
    targets=manifest()
    key=Ed25519PrivateKey.generate()
    nonce="b"*64
    old=make_receipt(targets,0,key,nonce)
    new=make_receipt(targets,1,key,nonce,old)
    pin=m.hashlib.sha256(new["public_key_pem"].encode()).hexdigest()
    snapshot={"local_state":state_at(0),"local_escrow_receipt":old}
    return targets,snapshot,new,pin,nonce,old,key

class Tests(unittest.TestCase):
 def setUp(self):
    self.targets,self.snapshot,self.receipt,self.pin,self.nonce,self.old,self.key=fixture()
 def check(self,**kwargs):
    args={"manifest":self.targets,"local_snapshot":self.snapshot,
          "remote_receipt":self.receipt,"remote_key_pin":self.pin,
          "nonce":self.nonce,"prior_remote_receipt":self.old,"fetcher":fetch}
    args.update(kwargs)
    return m.assess(**args)
 def test_whole_state_rollback_exposed(self):
    x=self.check()
    self.assertTrue(x["whole_snapshot_rollback_observed"])
    self.assertIn("WHOLE_STATE_ROLLBACK_DETECTED_FROM_REMOTE_ESCROW",x["faults"])
 def test_escrow_signature_and_both_forks(self):
    x=self.check()
    self.assertTrue(x["remote_signature_valid"])
    self.assertEqual(x["full_fork_readback"]["complete_branches_verified"],2)
    self.assertEqual(len(x["full_fork_readback"]["forks_retained"]),1)
 def test_old_snapshot_is_retained_intact(self):
    x=self.check()
    self.assertEqual(x["evidence_retained"][0]["complete_snapshot"],self.snapshot)
    self.assertEqual(x["evidence_retained"][1]["complete_receipt"],self.receipt)
 def test_no_recovery_despite_correct_detection(self):
    x=self.check()
    self.assertFalse(x["recovery_authorized"])
    self.assertFalse(x["lock_cleared"])
    self.assertEqual(x["independently_authenticated_witnesses"],0)
 def test_broken_new_escrow_predecessor(self):
    self.receipt["payload"]["previous_escrow_sha256"]="f"*64
    self.receipt["signature_base64"]=base64.b64encode(self.key.sign(
          m.canon(self.receipt["payload"]))).decode()
    self.assertIn("RESTORED_SNAPSHOT_ESCROW_LINK_BROKEN",self.check()["faults"])
 def test_same_receipt_not_independence(self):
    self.receipt=copy.deepcopy(self.old)
    self.assertIn("REMOTE_RECEIPT_REPLICA_NOT_INDEPENDENCE",self.check(prior_remote_receipt=None)["faults"])
 def test_remote_key_changed(self):
    other=Ed25519PrivateKey.generate()
    self.receipt=make_receipt(self.targets,1,other,self.nonce,self.old)
    self.pin=m.hashlib.sha256(self.receipt["public_key_pem"].encode()).hexdigest()
    self.assertIn("ESCROW_TRUST_KEY_CHANGED",self.check()["faults"])
 def test_missing_local_escrow(self):
    self.snapshot["local_escrow_receipt"]=None
    self.assertIn("LOCAL_ESCROW_RECEIPT_ABSENT",self.check()["faults"])
 def test_invalid_local_schema(self):
    self.snapshot={}
    self.assertIn("SNAPSHOT_SCHEMA_INVALID",self.check()["faults"])
 def test_remote_receipt_malformed(self):
    self.receipt={}
    self.assertIn("RECEIPT_ENVELOPE_INVALID",self.check()["faults"])
 def test_missing_remote_fork_bytes(self):
    def offline(url):raise OSError("no remote data")
    x=self.check(fetcher=offline)
    self.assertIn("COMPLETE_REMOTE_FORK_EVIDENCE_MISSING",x["faults"])
 def test_same_sequence_distinct_receipt_fork(self):
    self.receipt=make_receipt(self.targets,0,self.key,self.nonce)
    self.receipt["payload"]["retention_reference"]="different-source-owned-label"
    self.receipt["signature_base64"]=base64.b64encode(self.key.sign(
          m.canon(self.receipt["payload"]))).decode()
    self.assertIn("SAME_SEQUENCE_ESCROW_FORK_PRESERVED",self.check(prior_remote_receipt=None)["faults"])
 def test_remote_older_than_local(self):
    self.snapshot["local_escrow_receipt"]=self.receipt
    self.receipt=self.old
    self.snapshot["local_state"]=state_at(1)
    self.assertIn("REMOTE_ESCROW_STALE_RELATIVE_TO_LOCAL",self.check(prior_remote_receipt=None)["faults"])
 def test_missing_intermediate_receipts(self):
    self.receipt=make_receipt(self.targets,3,self.key,self.nonce,self.old)
    self.assertIn("MISSING_ESCROW_INTERMEDIATE_HISTORY",self.check()["faults"])
 def test_altered_remote_key_pin(self):
    self.pin="0"*64
    self.assertIn("ESCROW_SIGNER_KEY_PIN_MISMATCH",self.check()["faults"])
 def test_deterministic_report_hash(self):
    x=self.check()
    h=x.pop("evidence_sha256")
    self.assertEqual(h,m.sha(x))
if __name__=="__main__":unittest.main()
