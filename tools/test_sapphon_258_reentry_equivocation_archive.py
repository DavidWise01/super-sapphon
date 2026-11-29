#!/usr/bin/env python3
"""SAPPHON-258: repeated re-entry, permanent equivocation and fork conservation."""
import base64,copy,unittest
import sapphon_258_reentry_equivocation_archive as m
from test_sapphon_255_partition_highwater import make_claims,unavailable
from test_sapphon_252_nonce_escrow_rollback import manifest,fetch

def resign(record,key):
    p=record["receipt"]["payload"]
    record["receipt"]["signature_base64"]=base64.b64encode(key.sign(m.canonical(p))).decode()
def fixture():
    base,nonce,key=make_claims()
    original=copy.deepcopy(base[0]);ident=original["custodian_id"]
    stale=copy.deepcopy(original)
    stale["receipt"]["payload"]["row_count"]=5
    stale["advertised_sequence"]=5
    resign(stale,key)
    conflict=copy.deepcopy(original)
    conflict["receipt"]["payload"]["ledger_sha256"]="f"*64
    resign(conflict,key)
    later=copy.deepcopy(original)
    later["receipt"]["payload"]["row_count"]=7
    later["advertised_sequence"]=7
    later["receipt"]["payload"]["claimed_retention_epoch"]=2
    resign(later,key)
    stages=[[original],[unavailable(ident,"PARTITIONED")],[stale],
            [conflict],[unavailable(ident,"DELAYED")],[later],
            [copy.deepcopy(original)],[copy.deepcopy(later)]]
    return stages,nonce,key
class Tests(unittest.TestCase):
 def setUp(self):self.stages,self.nonce,self.key=fixture();self.forks=manifest()
 def audit(self,fetcher=fetch):
    return m.assess(self.stages,self.nonce,self.forks,fetcher)
 def test_eight_stages_retained(self):
    r=self.audit();self.assertEqual(len(r["stages_retained"]),8)
 def test_two_reentry_cycles(self):
    r=self.audit();self.assertEqual(r["observed_reentry_cycles"]["source-owner-negative-control"],2)
 def test_permanent_conflict_archive(self):
    r=self.audit();self.assertEqual(len(r["permanent_equivocation_archive"]),1)
    self.assertEqual(len(r["permanent_equivocation_archive"][0]["distinct_signed_states"]),2)
 def test_highwater_never_decreases(self):
    r=self.audit();self.assertEqual(r["conservative_highwater"]["source-owner-negative-control"]["row_count"],7)
 def test_archive_survives_later_highwater(self):
    r=self.audit();self.assertIn("PREVIOUS_EQUIVOCATION_STILL_PRESENT",r["stages_retained"][7]["faults"])
 def test_stale_signed_reentry_detected(self):
    self.assertIn("REENTRY_SEQUENCE_ROLLBACK",self.audit()["faults"])
 def test_receipt_replay_detected(self):
    self.assertIn("HISTORICAL_RECEIPT_REPLAY",self.audit()["faults"])
 def test_no_recovery_or_witness_promotion(self):
    r=self.audit();self.assertFalse(r["recovery_authorized"])
    self.assertFalse(r["lock_cleared"])
    self.assertEqual(r["independently_authenticated_witnesses"],0)
 def test_two_fork_bodies_each_stage(self):
    for stage in self.audit()["stages_retained"]:
        r=stage["signed_readback_audit"]["complete_remote_fork_readback"]
        self.assertEqual(r["complete_branches_verified"],2)
        self.assertEqual(len(r["forks_retained"]),1)
 def test_first_fork_loss(self):
    self.forks=self.forks[1:]
    self.assertIn("BOTH_COMPLETE_FORKS_REQUIRED",self.audit()["faults"])
 def test_second_fork_loss(self):
    self.forks=self.forks[:1]
    self.assertIn("BOTH_COMPLETE_FORKS_REQUIRED",self.audit()["faults"])
 def test_remote_fork_unavailable(self):
    def offline(url):raise OSError("offline")
    self.assertIn("BOTH_COMPLETE_FORKS_REQUIRED",self.audit(offline)["faults"])
 def test_tampered_reentry_signature(self):
    self.stages[5][0]["receipt"]["signature_base64"]="bad"
    self.assertIn("AVAILABLE_REENTRY_UNVERIFIED",self.audit()["faults"])
 def test_unhealed_partition(self):
    self.stages[7]=[unavailable("source-owner-negative-control","DELAYED")]
    self.assertIn("UNHEALED_PARTITION_RETAINED",self.audit()["faults"])
 def test_missing_stage_inventory(self):
    self.stages=self.stages[:1]
    self.assertIn("REENTRY_STAGE_INVENTORY_INVALID",self.audit()["faults"])
 def test_evidence_hash(self):
    r=self.audit();h=r.pop("evidence_sha256")
    self.assertEqual(h,m.digest(r))
if __name__=="__main__":unittest.main()
