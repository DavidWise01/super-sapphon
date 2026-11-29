#!/usr/bin/env python3
"""SAPPHON-273: 16 challenge sequence, forged provenance and replay tests."""
import base64,copy,hashlib,unittest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
import sapphon_273_nonce_freshness as gate
from test_sapphon_272_custody_challenge import fixture as old_fixture,ORIGIN,EDGES
from test_sapphon_252_nonce_escrow_rollback import manifest,fetch

NONCES=["a"*64,"d"*64]
def fixture():
    snap,common,branches,latest,links,inventory,witnesses,enrollments,responses,old_nonce,nonce,stages,rotations,attacks,keys=old_fixture()
    verifier=Ed25519PrivateKey.generate()
    pem=verifier.public_key().public_bytes(Encoding.PEM,PublicFormat.SubjectPublicKeyInfo).decode()
    pin=hashlib.sha256(pem.encode()).hexdigest()
    rounds=[]
    for i,ch_nonce in enumerate(NONCES):
        payload={"schema":gate.SCHEMA,"nonce":ch_nonce,"sequence":i,
                 "checkpoint_sha256":gate.digest(latest["envelope"]),
                 "claimed_verifier":"single-source-owned-verifier"}
        challenge={"payload":payload,"public_key_pem":pem,
                   "signature_base64":base64.b64encode(verifier.sign(gate.canon(payload))).decode()}
        new_responses=[]
        for k,response in enumerate(responses):
            q=copy.deepcopy(response)
            q["payload"]["challenge_nonce"]=ch_nonce
            q["response_signature_base64"]=base64.b64encode(
                keys[k].sign(gate.canon(q["payload"]))).decode()
            new_responses.append(q)
        rounds.append({"verifier_challenge":challenge,"responses":new_responses})
    # Signed response 0 from first round reused against new round 1:
    # signature still verifies, but nonce is stale and exact bytes replayed.
    rounds[1]["responses"][0]=copy.deepcopy(rounds[0]["responses"][0])
    return (snap,common,branches,latest,links,inventory,witnesses,enrollments,
         rounds,pin,copy.deepcopy(NONCES),nonce,stages,rotations,attacks,verifier,keys)

def resign_challenge(round_obj,key):
    p=round_obj["verifier_challenge"]["payload"]
    round_obj["verifier_challenge"]["signature_base64"]=base64.b64encode(
        key.sign(gate.canon(p))).decode()
def resign_response(response,key):
    p=response["payload"];response["response_signature_base64"]=base64.b64encode(
        key.sign(gate.canon(p))).decode()

class Cases(unittest.TestCase):
 def setUp(self):
    (self.snap,self.common,self.branches,self.latest,self.links,self.inventory,
    self.witnesses,self.enrollments,self.rounds,self.pin,self.expected,self.nonce,
    self.stages,self.rotations,self.attacks,self.verifier,self.keys)=fixture()
    self.forks=manifest()
 def audit(self,fetcher=fetch):
    return gate.assess(self.snap,self.common,self.branches,self.latest,self.links,
        self.inventory,self.witnesses,self.enrollments,self.rounds,self.pin,
        self.expected,self.nonce,self.stages,self.rotations,self.attacks,
        self.forks,ORIGIN,EDGES,fetcher)
 def test_two_signed_verifier_challenges(self):
    self.assertEqual(self.audit()["valid_source_owned_verifier_challenges"],2)
 def test_all_six_mock_response_signatures_remain_valid(self):
    self.assertEqual(self.audit()["valid_source_owned_custodian_responses"],6)
 def test_replayed_response_retained(self):
    self.assertIn("REPLAYED_SIGNED_RESPONSE",self.audit()["faults"])
 def test_stale_nonce_detected_even_with_valid_signature(self):
    self.assertIn("STALE_OR_WRONG_CHALLENGE_NONCE",self.audit()["faults"])
 def test_signed_verifier_not_external(self):
    self.assertIn("INDEPENDENT_VERIFIER_NONCE_ORIGIN_UNVERIFIED",self.audit()["faults"])
 def test_different_fresh_nonce_not_evidence_of_independent_custody(self):
    r=self.audit()
    self.assertEqual(r["independent_admission_gate"],"DENY")
    self.assertEqual(r["independently_authenticated_witnesses"],0)
 def test_verifier_signature_forgery(self):
    self.rounds[1]["verifier_challenge"]["signature_base64"]="bad"
    self.assertIn("VERIFIER_CHALLENGE_SIGNATURE_INVALID",self.audit()["faults"])
 def test_verifier_key_pin_substitution(self):
    self.pin="f"*64
    self.assertIn("VERIFIER_KEY_PIN_NOT_ENROLLED",self.audit()["faults"])
 def test_nonce_provenance_substitution(self):
    self.rounds[1]["verifier_challenge"]["payload"]["nonce"]="f"*64
    resign_challenge(self.rounds[1],self.verifier)
    self.assertIn("VERIFIER_NONCE_OR_PROVENANCE_NOT_BOUND",self.audit()["faults"])
 def test_replayed_verifier_challenge(self):
    self.rounds[1]["verifier_challenge"]=copy.deepcopy(self.rounds[0]["verifier_challenge"])
    self.assertIn("REPLAYED_VERIFIER_CHALLENGE",self.audit()["faults"])
 def test_wrong_checkpoint_challenge(self):
    self.rounds[1]["verifier_challenge"]["payload"]["checkpoint_sha256"]="f"*64
    resign_challenge(self.rounds[1],self.verifier)
    self.assertIn("VERIFIER_TARGET_CHECKPOINT_CHANGED",self.audit()["faults"])
 def test_wrong_verifier_sequence(self):
    self.rounds[1]["verifier_challenge"]["payload"]["sequence"]=0
    resign_challenge(self.rounds[1],self.verifier)
    self.assertIn("VERIFIER_SEQUENCE_MISMATCH",self.audit()["faults"])
 def test_retained_byte_claim_substitution(self):
    q=self.rounds[1]["responses"][1]
    q["payload"]["claimed_retained_bytes_sha256"]="f"*64
    resign_response(q,self.keys[1])
    r=self.audit()
    self.assertIn("CLAIMED_BYTES_NOT_INDEPENDENTLY_READ_BACK",r["faults"])
    self.assertEqual(r["independently_authenticated_witnesses"],0)
 def test_forged_custody_reply(self):
    self.rounds[1]["responses"][1]["response_signature_base64"]="bad"
    self.assertIn("CUSTODIAN_RESPONSE_SIGNATURE_INVALID",self.audit()["faults"])
 def test_unavailable_custodian(self):
    self.rounds[1]["responses"][2]["status"]="UNAVAILABLE"
    self.assertIn("CUSTODIAN_UNAVAILABLE",self.audit()["faults"])
 def test_both_forks_and_hold_with_valid_evidence_digest(self):
    r=self.audit();prior=r["latest_full_custody_and_fork_readback"]
    self.assertIsNotNone(prior)
    older=prior["complete_predecessor_witness_and_fork_evidence"]
    self.assertEqual(len(older["complete_historical_false_convergence_evidence"][
         "complete_competing_predecessor_archive"]["retained_complete_branch_fork_readbacks"]),2)
    for stage in older["complete_historical_false_convergence_evidence"]["source_owned_graph_comparison_at_epoch13"]["full_reconstructed_source_owned_graph"]["full_predecessor_evidence"]["all_stage_evidence"]:
        fork=stage["full_source_audit"]["complete_remote_fork_readback"]
        self.assertEqual(fork["complete_branches_verified"],2)
        self.assertEqual(len(fork["forks_retained"]),1)
    self.assertEqual(r["independently_authenticated_witnesses"],0)
    self.assertFalse(r["recovery_authorized"])
    self.assertFalse(r["lock_cleared"])
    h=r.pop("evidence_sha256");self.assertEqual(h,gate.digest(r))
if __name__=="__main__":unittest.main()
