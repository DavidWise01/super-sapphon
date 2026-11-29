#!/usr/bin/env python3
"""SAPPHON-256 partition healing and highwater conservation regressions."""
import base64,copy,unittest
import sapphon_256_partition_healing as m
from test_sapphon_255_partition_highwater import make_claims,clone_available,unavailable
from test_sapphon_252_nonce_escrow_rollback import manifest,fetch

def fixture():
    first,nonce,key=make_claims()
    second=clone_available(first[0],key,"delayed-source-owned-B")
    # Receipt signed for the delayed custodian, not fabricated at readback.
    steps=[
      [copy.deepcopy(first[0]),unavailable("delayed-source-owned-B","PARTITIONED")],
      [copy.deepcopy(first[0]),second],
    ]
    return steps,nonce,key

def resign(observation,key):
    p=observation["receipt"]["payload"]
    observation["receipt"]["signature_base64"]=base64.b64encode(
        key.sign(m.canonical(p))).decode()

class Tests(unittest.TestCase):
 def setUp(self):self.stages,self.nonce,self.key=fixture();self.manifest=manifest()
 def audit(self,fetcher=fetch):
    return m.assess(self.stages,self.nonce,self.manifest,fetcher)
 def test_healing_observations_retained(self):
    x=self.audit();self.assertEqual(len(x["stage_evidence"]),2)
    self.assertEqual(len(x["append_only_signed_claim_history"]),3)
 def test_two_forks_remain(self):
    for s in self.audit()["stage_evidence"]:
        f=s["source_audit"]["complete_remote_fork_readback"]
        self.assertEqual(f["complete_branches_verified"],2)
        self.assertEqual(len(f["forks_retained"]),1)
 def test_no_witness_promotion(self):
    x=self.audit();self.assertEqual(x["independently_authenticated_witnesses"],0)
    self.assertFalse(x["recovery_authorized"])
 def test_partitions_not_silent_consent(self):
    x=self.audit()
    self.assertIn("CUSTODIAN_PARTITIONED",x["faults"])
    self.assertNotIn("UNHEALED_PARTITIONS_REMAIN",x["faults"])
 def test_unhealed_partition(self):
    self.stages[1][1]=unavailable("delayed-source-owned-B","DELAYED")
    x=self.audit();self.assertIn("UNHEALED_PARTITIONS_REMAIN",x["faults"])
    self.assertIn("PARTITION_NOT_HEALED",x["faults"])
 def test_invalid_healed_receipt(self):
    self.stages[1][1]["receipt"]["signature_base64"]="garbage"
    self.assertIn("HEALING_WITHOUT_VALID_SIGNED_READBACK",self.audit()["faults"])
 def test_checkpoint_rollback(self):
    obs=self.stages[1][0]
    obs["receipt"]["payload"]["row_count"]=1
    obs["advertised_sequence"]=1
    resign(obs,self.key)
    self.assertIn("HEALED_HIGHWATER_ROLLBACK",self.audit()["faults"])
 def test_escrow_epoch_rollback(self):
    obs=self.stages[1][0]
    obs["receipt"]["payload"]["claimed_retention_epoch"]=0
    resign(obs,self.key)
    self.assertIn("HEALED_ESCROW_EPOCH_ROLLBACK",self.audit()["faults"])
 def test_same_height_contradiction(self):
    obs=self.stages[1][0]
    obs["receipt"]["payload"]["ledger_sha256"]="f"*64
    resign(obs,self.key)
    self.assertIn("HEALED_SAME_HEIGHT_CONTRADICTION",self.audit()["faults"])
 def test_disappearing_custodian(self):
    self.stages[1]=[self.stages[1][1]]
    self.assertIn("CUSTODIAN_DISAPPEARED_DURING_HEALING",self.audit()["faults"])
 def test_new_partition(self):
    self.stages[1][0]=unavailable("source-owner-negative-control","PARTITIONED")
    self.assertIn("NEW_PARTITION_DURING_HEALING",self.audit()["faults"])
 def test_invalid_stage_count(self):
    self.stages=self.stages[:1]
    self.assertIn("HEALING_STAGE_INVENTORY_INVALID",self.audit()["faults"])
 def test_first_fork_deleted(self):
    self.manifest=self.manifest[1:]
    self.assertIn("TWO_COMPLETE_COMPETING_FORKS_REQUIRED",self.audit()["faults"])
 def test_second_fork_deleted(self):
    self.manifest=self.manifest[:1]
    self.assertIn("TWO_COMPLETE_COMPETING_FORKS_REQUIRED",self.audit()["faults"])
 def test_escrow_unreachable(self):
    def offline(url):raise OSError("offline")
    self.assertIn("TWO_COMPLETE_COMPETING_FORKS_REQUIRED",self.audit(offline)["faults"])
 def test_report_hash(self):
    x=self.audit();h=x.pop("evidence_sha256")
    self.assertEqual(h,m.digest(x))
if __name__=="__main__":unittest.main()
