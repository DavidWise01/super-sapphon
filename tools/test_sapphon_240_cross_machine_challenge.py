#!/usr/bin/env python3
"""SAPPHON-240 local synthetic machine, custody, and replay tests."""
import base64,copy,hashlib,unittest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
import sapphon_240_cross_machine_challenge as m
def make(idx=0,nonce=None,seq=0,secret=None):
    key=secret or Ed25519PrivateKey.generate()
    machine="synthetic-host-"+str(idx)
    req={"machine_id":machine,"challenge_nonce":nonce or format(idx+1,"064x"),
         "session_id":"session-"+str(idx),
         "checkpoint_sha256":"a"*64,"retained_fork_sha256":"b"*64}
    p=dict(req,schema=m.SCHEMA,custodian_id="synthetic-custodian-"+str(idx),
           readback_sha256=req["checkpoint_sha256"],monotonic_sequence=seq)
    pem=key.public_key().public_bytes(Encoding.PEM,PublicFormat.SubjectPublicKeyInfo).decode()
    resp={"payload":p,"public_key_pem":pem,
          "signature_base64":base64.b64encode(key.sign(m.canon(p))).decode()}
    return req,resp,hashlib.sha256(pem.encode()).hexdigest()
def batch(n=3):
    triples=[make(i) for i in range(n)]
    return [x[0] for x in triples],[x[1] for x in triples],{x[0]["machine_id"]:x[2] for x in triples}
class Tests(unittest.TestCase):
 def test_three_signed_distinct_local_claims_remain_hold(self):
    q,r,a=batch();v=m.assess(q,r,a)
    self.assertEqual(v["locally_signed_responses"],3)
    self.assertEqual(v["independently_authenticated_witnesses"],0)
    self.assertFalse(v["recovery_authorized"])
 def test_all_fork_readback_claims_unverified(self):
    q,r,a=batch();v=m.assess(q,r,a)
    self.assertIn("FULL_FORK_REMOTE_READBACK_UNVERIFIED",v["blockers"])
 def test_tampered_signature(self):
    q,r,a=batch();r[0]["payload"]["session_id"]="altered"
    self.assertIn("SIGNATURE_INVALID",m.assess(q,r,a)["blockers"])
 def test_changed_nonce_rejected(self):
    q,r,a=batch();r[0]["payload"]["challenge_nonce"]="f"*64
    self.assertIn("SIGNATURE_INVALID",m.assess(q,r,a)["blockers"])
 def test_valid_but_wrong_challenge(self):
    q,r,a=batch();q[0]["challenge_nonce"]="f"*64
    self.assertIn("CHALLENGE_BINDING_INVALID",m.assess(q,r,a)["blockers"])
 def test_reused_key(self):
    key=Ed25519PrivateKey.generate()
    x=make(0,secret=key);y=make(1,secret=key)
    q=[x[0],y[0]];r=[x[1],y[1]];a={x[0]["machine_id"]:x[2],y[0]["machine_id"]:y[2]}
    self.assertIn("SIGNER_KEY_REUSED",m.assess(q,r,a)["blockers"])
 def test_duplicate_nonce(self):
    x=make(0);y=make(1,nonce=x[0]["challenge_nonce"])
    q=[x[0],y[0]];r=[x[1],y[1]]
    self.assertIn("CHALLENGE_REPLAY_WITHIN_BATCH",m.assess(q,r)["blockers"])
 def test_missing_pin(self):
    q,r,a=batch()
    self.assertIn("PROVISIONED_KEY_PIN_MISSING",m.assess(q,r,{})["blockers"])
 def test_wrong_pin(self):
    q,r,a=batch();a[q[0]["machine_id"]]="0"*64
    self.assertIn("KEY_PIN_MISMATCH",m.assess(q,r,a)["blockers"])
 def test_stale_remote_sequence(self):
    q,r,a=batch();prior={q[0]["machine_id"]:0}
    self.assertIn("REMOTE_SEQUENCE_REPLAY_OR_ROLLBACK",m.assess(q,r,a,prior)["blockers"])
 def test_sequence_extension_locally_qualifies(self):
    q,r,a=batch()
    r[0]["payload"]["monotonic_sequence"]=0
    self.assertNotIn("REMOTE_SEQUENCE_REPLAY_OR_ROLLBACK",m.assess(q,r,a,{q[0]["machine_id"]:-1})["blockers"])
 def test_missing_response(self):
    q,r,a=batch()
    self.assertIn("CHALLENGE_RESPONSE_CARDINALITY_MISMATCH",m.assess(q,r[:2],a)["blockers"])
 def test_invalid_inventory(self):
    self.assertIn("CHALLENGE_INVENTORY_INVALID",m.assess([],[])["blockers"])
 def test_invalid_response(self):
    q,r,a=batch()
    self.assertIn("RESPONSE_ENVELOPE_INVALID",m.assess(q,[{}],a)["blockers"])
 def test_report_digest(self):
    q,r,a=batch();v=m.assess(q,r,a);h=v.pop("evidence_sha256")
    self.assertEqual(h,m.digest(v))
 def test_no_winner_selection(self):
    q,r,a=batch();v=m.assess(q,r,a)
    self.assertEqual(v["reconciliation"],"NO_WINNER_SELECTED")
    self.assertFalse(v["lock_cleared"])
if __name__=="__main__":unittest.main()
