#!/usr/bin/env python3
"""SAPPHON-244 mocked enrollment and claimed restart continuity tests."""
import base64
import copy
import unittest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
import sapphon_244_custodian_enrollment as m

def fixture(n=3):
    enrollments=[];responses=[];pins={}
    keys=[]
    for idx in range(n):
        key=Ed25519PrivateKey.generate();keys.append(key)
        ident="synthetic-custodian-"+str(idx)
        pem=key.public_key().public_bytes(Encoding.PEM,PublicFormat.SubjectPublicKeyInfo).decode()
        entry={"custodian_id":ident,"administrative_domain":"claimed-domain-"+str(idx),
               "machine_id":"claimed-machine-"+str(idx),"public_key_pem":pem,
               "public_key_sha256":m.public_fingerprint(pem),
               "enrollment_provenance":"source-owned-mocked"}
        enrollments.append(entry);pins[ident]=entry["public_key_sha256"]
        for epoch in (0,1):
            payload={"schema":m.SCHEMA,"custodian_id":ident,
                     "session_id":ident+"-session-"+str(epoch),
                     "restart_epoch":epoch,"challenge_nonce":format((idx+1)*10+epoch,"064x"),
                     "checkpoint_sha256":"a"*64,"fork_a_sha256":"b"*64,
                     "fork_b_sha256":"c"*64}
            responses.append({"payload":payload,
              "signature_base64":base64.b64encode(key.sign(m.canon(payload))).decode()})
    return enrollments,responses,pins,keys

class Tests(unittest.TestCase):
 def test_three_local_claims_not_three_witnesses(self):
    e,o,p,_=fixture();r=m.assess(e,o,p)
    self.assertEqual(r["locally_valid_signatures"],6)
    self.assertEqual(r["independently_authenticated_witnesses"],0)
    self.assertFalse(r["recovery_authorized"])
 def test_missing_external_trust_root(self):
    e,o,p,_=fixture()
    self.assertIn("EXTERNAL_TRUST_ROOT_MISSING",m.assess(e,o,{})["blockers"])
 def test_wrong_root(self):
    e,o,p,_=fixture();p[e[0]["custodian_id"]]="0"*64
    self.assertIn("EXTERNAL_TRUST_ROOT_MISMATCH",m.assess(e,o,p)["blockers"])
 def test_identical_signer_key_fails_unique(self):
    e,o,p,_=fixture();e[1]["public_key_pem"]=e[0]["public_key_pem"]
    e[1]["public_key_sha256"]=e[0]["public_key_sha256"]
    self.assertIn("SIGNER_KEY_REUSED",m.assess(e,o,p)["blockers"])
 def test_duplicate_administrative_domain(self):
    e,o,p,_=fixture();e[1]["administrative_domain"]=e[0]["administrative_domain"]
    self.assertIn("ADMINISTRATIVE_DOMAIN_CLAIM_DUPLICATE",m.assess(e,o,p)["blockers"])
 def test_tampered_payload_invalid(self):
    e,o,p,_=fixture();o[0]["payload"]["checkpoint_sha256"]="f"*64
    self.assertIn("OBSERVATION_SIGNATURE_INVALID",m.assess(e,o,p)["blockers"])
 def test_tampered_signature_invalid(self):
    e,o,p,_=fixture();o[0]["signature_base64"]=base64.b64encode(bytes(64)).decode()
    self.assertIn("OBSERVATION_SIGNATURE_INVALID",m.assess(e,o,p)["blockers"])
 def test_nonce_replayed(self):
    e,o,p,_=fixture();o[1]["payload"]["challenge_nonce"]=o[0]["payload"]["challenge_nonce"]
    self.assertIn("NONCE_REPLAY",m.assess(e,o,p)["blockers"])
 def test_restart_epoch_replayed(self):
    e,o,p,_=fixture();o[1]["payload"]["restart_epoch"]=0
    self.assertIn("RESTART_EPOCH_REPLAY",m.assess(e,o,p)["blockers"])
 def test_same_session_id(self):
    e,o,p,_=fixture();o[1]["payload"]["session_id"]=o[0]["payload"]["session_id"]
    self.assertIn("SESSION_ID_REPLAY",m.assess(e,o,p)["blockers"])
 def test_changed_fork_digest_between_sessions(self):
    e,o,p,_=fixture();o[1]["payload"]["fork_b_sha256"]="d"*64
    self.assertIn("RETAINED_HISTORY_CHANGED_BETWEEN_SESSIONS",m.assess(e,o,p)["blockers"])
 def test_missing_second_session(self):
    e,o,p,_=fixture();o=[x for x in o if x["payload"]["restart_epoch"]==0]
    self.assertIn("CROSS_SESSION_OBSERVATION_INCOMPLETE",m.assess(e,o,p)["blockers"])
 def test_unknown_custodian(self):
    e,o,p,_=fixture();o[0]["payload"]["custodian_id"]="other"
    self.assertIn("UNENROLLED_CUSTODIAN",m.assess(e,o,p)["blockers"])
 def test_no_live_machine_claim(self):
    e,o,p,_=fixture();r=m.assess(e,o,p)
    self.assertIn("RESTART_ACTUAL_MACHINE_LIVENESS_UNVERIFIED",r["blockers"])
    self.assertFalse(r["external_anti_rollback_authenticated"])
 def test_empty_inventory(self):
    self.assertIn("ENROLLMENT_INVENTORY_INVALID",m.assess([],[])["blockers"])
 def test_deterministic_digest(self):
    e,o,p,_=fixture();r=m.assess(e,o,p);h=r.pop("evidence_sha256")
    self.assertEqual(m.digest(r),h)
if __name__=="__main__":unittest.main()
