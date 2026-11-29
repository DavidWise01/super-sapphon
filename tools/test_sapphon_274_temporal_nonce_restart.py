#!/usr/bin/env python3
"""SAPPHON-274: 16 signed bounded temporal challenge and restart tests."""
import base64,copy,hashlib,unittest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
import sapphon_274_temporal_nonce_restart as gate
from test_sapphon_273_nonce_freshness import fixture as older,ORIGIN,EDGES
from test_sapphon_252_nonce_escrow_rollback import manifest,fetch

def fixture():
    (snap,common,branches,latest,links,inventory,witnesses,enrollments,
     rounds,pin,expected,nonce,stages,rotations,attacks,verifier,keys)=older()
    claims=[]
    public=verifier.public_key().public_bytes(Encoding.PEM,PublicFormat.SubjectPublicKeyInfo).decode()
    for i,r in enumerate(rounds):
        p={"schema":gate.SCHEMA,
           "challenge_sha256":gate.digest(r["verifier_challenge"]),
           "nonce":expected[i],"counter":i+5,
           "issued_tick":100+i*100,"expires_tick":120+i*100,
           "claimed_verifier":"single-source-owned-verifier"}
        claims.append({"payload":p,"public_key_pem":public,
          "signature_base64":base64.b64encode(verifier.sign(gate.canon(p))).decode()})
    high={"highest_counter":6,"last_challenge_sha256":gate.digest(claims[-1]),
          "claimed_tick":205}
    events=[{"local_counter":5,"local_tick":140,"reused_nonce":expected[0],
             "claimed_response_tick":115,"retained_challenge_index":0},
            {"local_counter":7,"local_tick":240,"reused_nonce":"e"*64,
             "claimed_response_tick":215,"retained_challenge_index":1}]
    return (snap,common,branches,latest,links,inventory,witnesses,enrollments,
      rounds,pin,expected,claims,events,high,nonce,stages,rotations,attacks,verifier)

def resign(claim,key):
    claim["signature_base64"]=base64.b64encode(
        key.sign(gate.canon(claim["payload"]))).decode()

class Cases(unittest.TestCase):
 def setUp(self):
    (self.snap,self.common,self.branches,self.latest,self.links,self.inventory,
     self.witnesses,self.enrollments,self.rounds,self.pin,self.expected,self.claims,
     self.events,self.high,self.nonce,self.stages,self.rotations,self.attacks,
     self.verifier)=fixture()
    self.forks=manifest()
 def audit(self,fetcher=fetch):
    return gate.assess(self.snap,self.common,self.branches,self.latest,
      self.links,self.inventory,self.witnesses,self.enrollments,self.rounds,
      self.pin,self.expected,self.claims,self.events,self.high,self.nonce,
      self.stages,self.rotations,self.attacks,self.forks,ORIGIN,EDGES,fetcher)
 def test_source_owned_signed_temporal_claims(self):
    self.assertTrue(all(c["source_owned_signature_valid"] for c in self.audit()["all_temporal_signed_challenges"]))
 def test_reused_restart_counter_detected(self):
    self.assertIn("RESTART_COUNTER_ROLLBACK_OR_REUSE",self.audit()["faults"])
 def test_reused_restart_nonce_detected(self):
    self.assertIn("RESTART_NONCE_REPLAY",self.audit()["faults"])
 def test_clock_rollback_may_mask_expiration(self):
    self.assertIn("UNTRUSTED_CLOCK_ROLLBACK_MAY_MASK_EXPIRATION",self.audit()["faults"])
 def test_two_challenge_counters(self):
    self.assertEqual([x["full_signed_temporal_claim"]["payload"]["counter"] for x in self.audit()["all_temporal_signed_challenges"]],[5,6])
 def test_counter_backward(self):
    self.claims[1]["payload"]["counter"]=4;resign(self.claims[1],self.verifier)
    self.assertIn("COUNTER_BACKWARD_OR_REUSED",self.audit()["faults"])
 def test_duplicate_counter(self):
    self.claims[1]["payload"]["counter"]=5;resign(self.claims[1],self.verifier)
    self.assertIn("DUPLICATE_COUNTER",self.audit()["faults"])
 def test_same_nonce_across_challenges(self):
    self.claims[1]["payload"]["nonce"]=self.expected[0];resign(self.claims[1],self.verifier)
    self.assertIn("NONCE_REUSE",self.audit()["faults"])
 def test_expiration_window_exceeds_bound(self):
    self.claims[1]["payload"]["expires_tick"]=400;resign(self.claims[1],self.verifier)
    self.assertIn("EXPIRATION_WINDOW_INVALID",self.audit()["faults"])
 def test_expiry_before_issue(self):
    self.claims[1]["payload"]["expires_tick"]=self.claims[1]["payload"]["issued_tick"]
    resign(self.claims[1],self.verifier)
    self.assertIn("EXPIRATION_WINDOW_INVALID",self.audit()["faults"])
 def test_verifier_signature_forgery(self):
    self.claims[1]["signature_base64"]="bad"
    self.assertIn("TEMPORAL_SIGNATURE_INVALID",self.audit()["faults"])
 def test_temporal_source_challenge_substitution(self):
    self.claims[1]["payload"]["challenge_sha256"]="f"*64;resign(self.claims[1],self.verifier)
    self.assertIn("TEMPORAL_CHALLENGE_BYTES_NOT_BOUND",self.audit()["faults"])
 def test_retained_highwater_backward(self):
    self.high["highest_counter"]=5
    self.assertIn("CLAIMED_RETAINED_HIGHWATER_BEHIND_OBSERVED",self.audit()["faults"])
 def test_response_after_expiry(self):
    self.events[1]["claimed_response_tick"]=221
    self.assertIn("RESPONSE_EXPIRED_AT_CLAIMED_TICK",self.audit()["faults"])
 def test_restart_was_simulated_not_independent(self):
    r=self.audit();self.assertIn("SOURCE_OWNED_RESTART_IS_NOT_REAL_PROCESS_RESTART",r["faults"])
    self.assertEqual(r["independently_authenticated_witnesses"],0)
 def test_both_complete_synthetic_forks_and_hold(self):
    r=self.audit();old=r["complete_predecessor_signed_replay_and_fork_evidence"]
    p=old["latest_full_custody_and_fork_readback"]["complete_predecessor_witness_and_fork_evidence"]["complete_historical_false_convergence_evidence"]
    self.assertEqual(len(p["complete_competing_predecessor_archive"]["retained_complete_branch_fork_readbacks"]),2)
    for s in p["source_owned_graph_comparison_at_epoch13"]["full_reconstructed_source_owned_graph"]["full_predecessor_evidence"]["all_stage_evidence"]:
        f=s["full_source_audit"]["complete_remote_fork_readback"]
        self.assertEqual(f["complete_branches_verified"],2)
        self.assertEqual(len(f["forks_retained"]),1)
    self.assertFalse(r["recovery_authorized"]);self.assertFalse(r["lock_cleared"])
    h=r.pop("evidence_sha256");self.assertEqual(h,gate.digest(r))
if __name__=="__main__":unittest.main()
