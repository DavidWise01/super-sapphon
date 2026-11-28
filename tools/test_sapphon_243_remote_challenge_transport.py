#!/usr/bin/env python3
"""SAPPHON-243 endpoint challenge tests: mock transport, no external witness."""
import base64
import copy
import unittest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
import sapphon_243_remote_challenge_transport as m
from test_sapphon_230_competing_sessions import sample_competitors

def fixtures():
    candidates,bundle,anchor=sample_competitors()
    keys=[Ed25519PrivateKey.generate() for _ in candidates]
    endpoints=[]
    for i,c in enumerate(candidates):
        pem=keys[i].public_key().public_bytes(Encoding.PEM,PublicFormat.SubjectPublicKeyInfo).decode()
        endpoints.append({"candidate_id":c["candidate_id"],
              "url":"https://custody-"+str(i)+".example.org/challenge",
              "expected_signing_key_pem":pem,
              "claimed_custodian":"synthetic-"+str(i),
              "ancestry_root":"source-owned-fixture"})
    return candidates,bundle,anchor,endpoints,keys

def responder(candidates,keys,mutate=None):
    originals={c["candidate_id"]:c for c in candidates}
    def fetch(url,request):
        ident=request["candidate_id"]
        p={"schema":m.SCHEMA,"candidate_id":ident,"nonce":request["nonce"],
           "complete_candidate":copy.deepcopy(originals[ident]),
           "session_set_sha256":request["expected_session_set_sha256"]}
        if mutate:mutate(p)
        idx=next(i for i,c in enumerate(candidates) if c["candidate_id"]==ident)
        signature=base64.b64encode(keys[idx].sign(m.canon(p))).decode()
        return m.canon({"payload":p,"signature_base64":signature})
    return fetch

class Tests(unittest.TestCase):
 def setUp(self):
    self.c,self.b,self.a,self.e,self.k=fixtures()
    self.n=["1"*64,"2"*64]
 def run_case(self,transport=None):
    return m.assess(self.c,self.b,self.a,self.e,transport or responder(self.c,self.k),self.n)
 def test_complete_locally_signed_responses(self):
    o=self.run_case()
    self.assertEqual(o["signed_remote_readbacks_locally_qualified"],2)
    self.assertEqual(len(o["signed_forks_retained"]),1)
    self.assertEqual(o["independently_authenticated_witnesses"],0)
    self.assertFalse(o["recovery_authorized"])
 def test_original_complete_histories_retained(self):
    o=self.run_case()
    self.assertEqual(o["original_complete_signed_histories_retained"][0]["complete_candidate"],self.c[0])
    self.assertEqual(o["original_complete_signed_histories_retained"][1]["complete_candidate"],self.c[1])
 def test_nonce_swap(self):
    def changed(p):p["nonce"]="f"*64
    self.assertIn("NONCE_OR_CANDIDATE_BINDING_INVALID",self.run_case(responder(self.c,self.k,changed))["blockers"])
 def test_substituted_history(self):
    def changed(p):p["complete_candidate"]["candidate_id"]="substituted"
    self.assertIn("COMPLETE_SIGNED_HISTORY_SUBSTITUTED",self.run_case(responder(self.c,self.k,changed))["blockers"])
 def test_wrong_digest(self):
    def changed(p):p["session_set_sha256"]="f"*64
    self.assertIn("SESSION_SET_DIGEST_MISMATCH",self.run_case(responder(self.c,self.k,changed))["blockers"])
 def test_wrong_signing_key(self):
    self.e[0]["expected_signing_key_pem"]=self.e[1]["expected_signing_key_pem"]
    self.assertIn("REMOTE_RESPONSE_SIGNATURE_INVALID",self.run_case()["blockers"])
 def test_reused_nonce(self):
    self.n=["1"*64,"1"*64]
    self.assertIn("CHALLENGE_NONCE_INVALID_OR_REUSED",self.run_case()["blockers"])
 def test_missing_endpoint(self):
    self.e=self.e[:1]
    self.assertIn("ENDPOINT_INVENTORY_INCOMPLETE",self.run_case()["blockers"])
 def test_duplicate_candidate_endpoint(self):
    self.e[1]["candidate_id"]=self.e[0]["candidate_id"]
    self.assertIn("DUPLICATE_CANDIDATE_ENDPOINT",self.run_case()["blockers"])
 def test_private_ip_rejected(self):
    self.e[0]["url"]="https://127.0.0.1/challenge"
    self.assertIn("IP_LITERAL_FORBIDDEN",self.run_case()["blockers"])
 def test_network_unavailable(self):
    def missing(url,query):raise OSError("offline")
    self.assertIn("TRANSPORT_FAILURE_OSError",self.run_case(missing)["blockers"])
 def test_non_json_response(self):
    self.assertIn("RESPONSE_JSON_INVALID",self.run_case(lambda url,q:b"not json")["blockers"])
 def test_unsigned_response(self):
    self.assertIn("SIGNED_ENVELOPE_INVALID",self.run_case(lambda url,q:b'{}')["blockers"])
 def test_not_independent_even_distinct_claims(self):
    self.e[0]["ancestry_root"]="a"
    self.e[1]["ancestry_root"]="b"
    o=self.run_case()
    self.assertIn("INDEPENDENT_REMOTE_OPERATOR_IDENTITY_UNVERIFIED",o["blockers"])
    self.assertEqual(o["reconciliation"],"NO_WINNER_SELECTED")
 def test_deterministic_report_digest(self):
    o=self.run_case();h=o.pop("evidence_sha256")
    self.assertEqual(h,m.digest(o))
 def test_predecessor_invalid(self):
    self.c=self.c[:1];self.e=self.e[:1];self.n=self.n[:1]
    self.assertIn("SIGNED_FORK_PREDECESSOR_INVALID",self.run_case()["blockers"])
if __name__=="__main__":unittest.main()
