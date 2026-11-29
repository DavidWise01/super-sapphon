#!/usr/bin/env python3
"""SAPPHON-272: sixteen external enrollment/custody negative controls."""
import base64,copy,unittest
import sapphon_272_custody_challenge as gate
from test_sapphon_271_witness_admission import fixture as previous,ORIGIN,EDGES
from test_sapphon_252_nonce_escrow_rollback import manifest,fetch
CHALLENGE="a"*64

def fixture():
    snap,common,branches,latest,links,inventory,witnesses,nonce,stages,rotations,attacks,keys=previous()
    enrollments=[];responses=[];checkpoint=gate.digest(latest["envelope"])
    for i,w in enumerate(witnesses):
        identity=w["payload"]["claimed_custodian"]
        enrollments.append({
           "claimed_custodian":identity,
           "claimed_key_pin":w["key_pin"],
           "claimed_issuer":"source-owned-enrollment-mock",
           "claimed_owner_root":"DavidWise01/super-sapphon",
           "claimed_external_retention":True,
           "claimed_issuer_authentication":True,
           "claimed_independent_control":True})
        p={"schema":gate.SCHEMA,"challenge_nonce":CHALLENGE,
           "checkpoint_sha256":checkpoint,"claimed_custodian":identity,
           "claimed_retained_bytes_sha256":chr(ord("b")+i)*64}
        responses.append({"payload":p,"status":"RESPONSE",
           "response_signature_base64":base64.b64encode(keys[i].sign(gate.canon(p))).decode()})
    return (snap,common,branches,latest,links,inventory,witnesses,enrollments,
            responses,CHALLENGE,nonce,stages,rotations,attacks,keys)
def resign(response,key):
    response["response_signature_base64"]=base64.b64encode(
        key.sign(gate.canon(response["payload"]))).decode()

class Cases(unittest.TestCase):
 def setUp(self):
    (self.snap,self.common,self.branches,self.latest,self.links,self.inventory,
     self.witnesses,self.enrollments,self.responses,self.challenge,self.nonce,
     self.stages,self.rotations,self.attacks,self.keys)=fixture()
    self.forks=manifest()
 def audit(self,fetcher=fetch):
    return gate.assess(self.snap,self.common,self.branches,self.latest,self.links,
       self.inventory,self.witnesses,self.enrollments,self.responses,
       self.challenge,self.nonce,self.stages,self.rotations,self.attacks,
       self.forks,ORIGIN,EDGES,fetcher)
 def test_three_valid_challenge_signatures(self):
    self.assertEqual(self.audit()["source_owned_signature_valid_responses"],3)
 def test_all_independent_admission_denied(self):
    r=self.audit();self.assertEqual(r["independently_authenticated_witnesses"],0)
    self.assertEqual(r["independent_admission_gate"],"DENY")
 def test_claimed_issuer_not_authority(self):
    self.assertIn("SELF_ATTESTED_ISSUER_NOT_AUTHENTICATED",self.audit()["faults"])
 def test_claimed_custody_not_independent(self):
    self.assertIn("SELF_ATTESTED_CONTROL_NOT_INDEPENDENT",self.audit()["faults"])
 def test_claimed_retention_not_verified(self):
    self.assertIn("SELF_ATTESTED_RETENTION_NOT_VERIFIED",self.audit()["faults"])
 def test_common_owner_control(self):
    self.assertIn("COMMON_SELF_DECLARED_OWNER",self.audit()["faults"])
 def test_duplicate_enrollment_identity(self):
    self.enrollments[1]["claimed_custodian"]=self.enrollments[0]["claimed_custodian"]
    self.assertIn("DUPLICATE_ENROLLMENT_IDENTITY",self.audit()["faults"])
 def test_enrollment_key_mismatch(self):
    self.enrollments[1]["claimed_key_pin"]="f"*64
    self.assertIn("ENROLLMENT_WITNESS_KEY_MISMATCH",self.audit()["faults"])
 def test_custodian_unavailable(self):
    self.responses[1]["status"]="UNAVAILABLE"
    self.assertIn("EXTERNAL_CUSTODIAN_UNAVAILABLE",self.audit()["faults"])
 def test_wrong_nonce(self):
    self.responses[1]["payload"]["challenge_nonce"]="f"*64
    resign(self.responses[1],self.keys[1])
    self.assertIn("CHALLENGE_RESPONSE_NONCE_MISMATCH",self.audit()["faults"])
 def test_wrong_checkpoint_binding(self):
    self.responses[1]["payload"]["checkpoint_sha256"]="f"*64
    resign(self.responses[1],self.keys[1])
    self.assertIn("CHALLENGE_RESPONSE_CHECKPOINT_MISMATCH",self.audit()["faults"])
 def test_forged_signature(self):
    self.responses[1]["response_signature_base64"]="bad"
    self.assertIn("CHALLENGE_SIGNATURE_INVALID",self.audit()["faults"])
 def test_replayed_signed_challenge_response(self):
    self.responses.append(copy.deepcopy(self.responses[0]))
    self.assertIn("REPLAYED_CHALLENGE_RESPONSE",self.audit()["faults"])
 def test_missing_third_enrollment(self):
    self.enrollments.pop()
    self.assertIn("THREE_EXTERNAL_ENROLLMENTS_NOT_PRESENT",self.audit()["faults"])
 def test_three_issuer_names_still_not_independent(self):
    for i,e in enumerate(self.enrollments):
        e["claimed_issuer"]="unverified-external-issuer-"+str(i)
        e["claimed_owner_root"]="unverified-owner-"+str(i)
    self.assertEqual(self.audit()["independently_authenticated_witnesses"],0)
 def test_both_complete_histories_and_hold(self):
    r=self.audit()
    prior=r["complete_predecessor_witness_and_fork_evidence"]
    self.assertEqual(len(prior["complete_historical_false_convergence_evidence"]["complete_competing_predecessor_archive"]["retained_complete_branch_fork_readbacks"]),2)
    for s in prior["complete_historical_false_convergence_evidence"]["source_owned_graph_comparison_at_epoch13"]["full_reconstructed_source_owned_graph"]["full_predecessor_evidence"]["all_stage_evidence"]:
        f=s["full_source_audit"]["complete_remote_fork_readback"]
        self.assertEqual(f["complete_branches_verified"],2)
        self.assertEqual(len(f["forks_retained"]),1)
    self.assertFalse(r["recovery_authorized"]);self.assertFalse(r["lock_cleared"])
    self.assertEqual(r["reconciliation"],"NO_WINNER_SELECTED")
    h=r.pop("evidence_sha256");self.assertEqual(h,gate.digest(r))
if __name__=="__main__":unittest.main()
