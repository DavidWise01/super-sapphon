#!/usr/bin/env python3
"""SAPPHON-257: 16 partition re-entry, signed highwater, history-loss regressions."""
import base64,copy,unittest
import sapphon_257_reentry_equivocation as gate
from test_sapphon_255_partition_highwater import make_claims,unavailable
from test_sapphon_252_nonce_escrow_rollback import manifest,fetch

def resign(record,key):
    p=record["receipt"]["payload"]
    record["receipt"]["signature_base64"]=base64.b64encode(
        key.sign(gate.canonical(p))).decode()

def fixture():
    originals,nonce,key=make_claims()
    ident=originals[0]["custodian_id"]
    first=copy.deepcopy(originals[0])
    stale=copy.deepcopy(first)
    stale["receipt"]["payload"]["row_count"]=5
    stale["advertised_sequence"]=5
    resign(stale,key)
    contradicted=copy.deepcopy(first)
    contradicted["receipt"]["payload"]["ledger_sha256"]="f"*64
    resign(contradicted,key)
    stages=[[first],[unavailable(ident,"PARTITIONED")],
            [stale],[contradicted]]
    return stages,nonce,key

class Tests(unittest.TestCase):
 def setUp(self):
    self.stages,self.nonce,self.key=fixture();self.forks=manifest()
 def audit(self,fetcher=fetch):
    return gate.assess(self.stages,self.nonce,self.forks,fetcher)
 def test_full_four_stage_history(self):
    r=self.audit()
    self.assertEqual(len(r["stages_retained"]),4)
    self.assertEqual(len(r["append_only_observation_history"]),4)
 def test_signed_stale_after_partition_detected(self):
    self.assertIn("REENTERED_STALE_SIGNED_HIGHWATER",self.audit()["faults"])
 def test_same_height_historical_equivocation(self):
    self.assertIn("HISTORICAL_SAME_HEIGHT_SIGNED_EQUIVOCATION",self.audit()["faults"])
 def test_earlier_highwater_not_lowered(self):
    r=self.audit()
    self.assertEqual(r["conservative_highwater"]["source-owner-negative-control"]["row_count"],6)
 def test_partition_claim_retained(self):
    r=self.audit()
    self.assertIn("CUSTODIAN_PARTITIONED",r["faults"])
    self.assertEqual(r["append_only_observation_history"][1]["state"],"PARTITIONED")
 def test_reentry_observed_not_independent(self):
    self.assertIn("CUSTODIAN_REENTRY_OBSERVED_NOT_INDEPENDENT",self.audit()["faults"])
 def test_zero_witnesses(self):
    self.assertEqual(self.audit()["independently_authenticated_witnesses"],0)
 def test_no_recovery_or_fork_winner(self):
    r=self.audit()
    self.assertFalse(r["recovery_authorized"])
    self.assertFalse(r["lock_cleared"])
    self.assertEqual(r["reconciliation"],"NO_WINNER_SELECTED")
 def test_both_complete_forks_each_stage(self):
    for stage in self.audit()["stages_retained"]:
        out=stage["source_owned_signed_assessment"]["complete_remote_fork_readback"]
        self.assertEqual(out["complete_branches_verified"],2)
        self.assertEqual(len(out["forks_retained"]),1)
 def test_unhealed_partition_stays_blocked(self):
    self.stages[2]=self.stages[1]
    self.stages[3]=self.stages[1]
    self.assertIn("CUSTODIAN_PARTITION_NOT_FULLY_HEALED",self.audit()["faults"])
 def test_tampered_reentry_signature(self):
    self.stages[2][0]["receipt"]["signature_base64"]="bad"
    self.assertIn("REENTRY_OR_ACTIVE_READBACK_UNVERIFIED",self.audit()["faults"])
 def test_stale_escrow_epoch(self):
    rec=self.stages[2][0]
    rec["receipt"]["payload"]["claimed_retention_epoch"]=0
    resign(rec,self.key)
    self.assertIn("REENTERED_STALE_ESCROW_EPOCH",self.audit()["faults"])
 def test_missing_first_fork(self):
    self.forks=self.forks[1:]
    self.assertIn("BOTH_COMPLETE_FORK_HISTORIES_MANDATORY",self.audit()["faults"])
 def test_missing_second_fork(self):
    self.forks=self.forks[:1]
    self.assertIn("BOTH_COMPLETE_FORK_HISTORIES_MANDATORY",self.audit()["faults"])
 def test_unavailable_both_forks(self):
    def offline(url):raise OSError("unavailable")
    self.assertIn("BOTH_COMPLETE_FORK_HISTORIES_MANDATORY",self.audit(offline)["faults"])
 def test_report_digest(self):
    result=self.audit();prior=result.pop("evidence_sha256")
    self.assertEqual(prior,gate.digest(result))
if __name__=="__main__":unittest.main()
