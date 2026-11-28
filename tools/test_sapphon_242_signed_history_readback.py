#!/usr/bin/env python3
"""SAPPHON-242 complete signed-history readback and adversarial tests."""
import copy
import unittest
import sapphon_242_signed_history_readback as m
from test_sapphon_230_competing_sessions import sample_competitors

def fixture():
    c,b,a=sample_competitors()
    req=[{"candidate_id":x["candidate_id"],
          "nonce":format(i+1,"064x"),
          "expected_session_set_sha256":m.digest(x["sessions"])} for i,x in enumerate(c)]
    readbacks=[{"candidate_id":x["candidate_id"],
                "nonce":req[i]["nonce"],
                "complete_candidate":copy.deepcopy(x),
                "claimed_custodian":"source-owned-synthetic-"+str(i)}
               for i,x in enumerate(c)]
    return c,b,a,req,readbacks

class Tests(unittest.TestCase):
 def test_signed_fork_complete_readback_local(self):
    c,b,a,q,r=fixture();x=m.assess(c,b,a,q,r)
    self.assertEqual(len(x["signed_forks_retained"]),1)
    self.assertEqual(x["locally_verified_readbacks"],2)
    self.assertEqual(x["independently_authenticated_witnesses"],0)
    self.assertFalse(x["recovery_authorized"])
 def test_both_original_signed_histories_preserved(self):
    c,b,a,q,r=fixture();x=m.assess(c,b,a,q,r)
    self.assertEqual(x["complete_signed_candidates_retained"][0]["complete_candidate"],c[0])
    self.assertEqual(x["complete_signed_candidates_retained"][1]["complete_candidate"],c[1])
 def test_missing_readback(self):
    c,b,a,q,r=fixture();x=m.assess(c,b,a,q,r[:1])
    self.assertIn("READBACK_INVENTORY_INVALID",x["blockers"])
 def test_mutated_complete_history(self):
    c,b,a,q,r=fixture();r[0]["complete_candidate"]["sessions"][0]["session_id"]="tamper"
    x=m.assess(c,b,a,q,r)
    self.assertIn("READBACK_SIGNED_HISTORY_SUBSTITUTED",x["blockers"])
 def test_nonce_replay(self):
    c,b,a,q,r=fixture();q[1]["nonce"]=q[0]["nonce"]
    self.assertIn("CHALLENGE_NONCE_REUSED",m.assess(c,b,a,q,r)["blockers"])
 def test_changed_nonce(self):
    c,b,a,q,r=fixture();r[0]["nonce"]="f"*64
    self.assertIn("READBACK_NONCE_BINDING_INVALID",m.assess(c,b,a,q,r)["blockers"])
 def test_wrong_expected_session(self):
    c,b,a,q,r=fixture();q[0]["expected_session_set_sha256"]="f"*64
    self.assertIn("CHALLENGE_SESSION_DIGEST_MISMATCH",m.assess(c,b,a,q,r)["blockers"])
 def test_no_signed_fork(self):
    c,b,a,q,r=fixture()
    x=m.assess(c[:1],b,a,q[:1],r[:1])
    self.assertIn("SIGNED_FORK_NOT_ESTABLISHED",x["blockers"])
 def test_duplicate_readback(self):
    c,b,a,q,r=fixture();r[1]=copy.deepcopy(r[0])
    self.assertIn("READBACK_CANDIDATE_REPEATED",m.assess(c,b,a,q,r)["blockers"])
 def test_duplicate_challenge(self):
    c,b,a,q,r=fixture();q[1]["candidate_id"]=q[0]["candidate_id"]
    self.assertIn("CHALLENGE_CANDIDATE_DUPLICATE",m.assess(c,b,a,q,r)["blockers"])
 def test_invalid_custodian_label(self):
    c,b,a,q,r=fixture();r[0]["claimed_custodian"]=""
    self.assertIn("READBACK_CUSTODIAN_LABEL_INVALID",m.assess(c,b,a,q,r)["blockers"])
 def test_bad_original_signed_head(self):
    c,b,a,q,r=fixture();c[0]["signed_head"]["payload"]["head_sha256"]="f"*64
    self.assertIn("SIGNED_SESSION_PREDECESSOR_INVALID",m.assess(c,b,a,q,r)["blockers"])
 def test_deterministic_report_digest(self):
    c,b,a,q,r=fixture();x=m.assess(c,b,a,q,r)
    h=x.pop("evidence_sha256");self.assertEqual(m.digest(x),h)
 def test_source_owned_claims_not_external(self):
    c,b,a,q,r=fixture();x=m.assess(c,b,a,q,r)
    self.assertIn("CUSTODIAN_INDEPENDENCE_NOT_VERIFIED",x["blockers"])
    self.assertEqual(x["reconciliation"],"NO_WINNER_SELECTED")
if __name__=="__main__":unittest.main()
