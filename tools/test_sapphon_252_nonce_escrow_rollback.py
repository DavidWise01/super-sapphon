#!/usr/bin/env python3
"""SAPPHON-252 synthetic signed escrow and whole-ledger rollback tests."""
import base64,copy,json,pathlib,unittest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
import sapphon_252_nonce_escrow_rollback as m
import sapphon_251_nonce_persistence as ledger
from test_sapphon_251_nonce_persistence import fixture,second_round

ROOT=pathlib.Path(__file__).resolve().parent.parent/"qualification"
def manifest():return json.loads((ROOT/"sapphon-241-remote-manifest.json").read_text())
def fetch(url):
    name=url.split("?")[0].rsplit("/",1)[-1]
    return {"status":200,"bytes":(ROOT/name).read_bytes()}
def prepare():
    original=fixture()
    q,r,k,p,_=original
    earlier=ledger.assess(q,r,k,external_pins=p)["proposed_ledger"]
    new=second_round(original)
    q,r,k,p,_=new
    latest=ledger.assess(q,r,k,earlier,p)["proposed_ledger"]
    key=Ed25519PrivateKey.generate()
    pem=key.public_key().public_bytes(Encoding.PEM,PublicFormat.SubjectPublicKeyInfo).decode()
    forks={row["id"]:row["expected_byte_sha256"] for row in manifest()}
    nonce="a"*64
    payload={"schema":m.SCHEMA,"challenge_nonce":nonce,
      "ledger_sha256":m.digest(latest),"row_count":len(latest["rows"]),
      "ledger_head_sha256":latest["head_sha256"],
      "highwaters":latest["highwaters"],"fork_byte_sha256":forks,
      "claimed_custodian":"source-owner-negative-control","claimed_retention_epoch":1}
    env={"payload":payload,"public_key_pem":pem,
       "signature_base64":base64.b64encode(key.sign(m.canonical(payload))).decode()}
    pin=m.fingerprint(pem)
    return earlier,latest,env,pin,nonce,key

class Tests(unittest.TestCase):
 def setUp(self):self.local,self.latest,self.env,self.pin,self.nonce,self.key=prepare()
 def audit(self,fetcher=fetch):
    return m.assess(self.local,self.latest,self.env,self.pin,self.nonce,manifest(),fetcher)
 def resign(self):
    p=self.env["payload"]
    self.env["signature_base64"]=base64.b64encode(self.key.sign(m.canonical(p))).decode()
 def test_newer_retained_ledger_exposes_snapshot(self):
    x=self.audit()
    self.assertTrue(x["whole_ledger_rollback_observed"],x["faults"])
    self.assertTrue(x["signature_valid"])
 def test_complete_fork_conflict_retained(self):
    x=self.audit()
    self.assertEqual(x["fork_observation"]["complete_branches_verified"],2)
    self.assertEqual(len(x["fork_observation"]["forks_retained"]),1)
 def test_no_witness_promotion(self):
    x=self.audit()
    self.assertEqual(x["independently_authenticated_witnesses"],0)
    self.assertFalse(x["recovery_authorized"])
 def test_identical_replica_not_highwater(self):
    self.local=copy.deepcopy(self.latest)
    self.assertIn("RETAINED_LEDGER_IS_IDENTICAL_REPLICA",self.audit()["faults"])
 def test_tampered_signature(self):
    self.env["signature_base64"]=base64.b64encode(bytes(64)).decode()
    self.assertIn("ESCROW_SIGNATURE_INVALID",self.audit()["faults"])
 def test_wrong_key_pin(self):
    self.pin="f"*64
    self.assertIn("ESCROW_SIGNER_PIN_MISMATCH",self.audit()["faults"])
 def test_nonce_substitution(self):
    self.nonce="b"*64
    self.assertIn("ESCROW_NONCE_NOT_BOUND",self.audit()["faults"])
 def test_ledger_hash_substitution(self):
    self.env["payload"]["ledger_sha256"]="f"*64;self.resign()
    self.assertIn("ESCROW_LEDGER_BODY_SUBSTITUTED",self.audit()["faults"])
 def test_fork_hash_substitution(self):
    self.env["payload"]["fork_byte_sha256"]["branch-alpha"]="f"*64;self.resign()
    self.assertIn("ESCROW_FORK_BYTES_MISMATCH",self.audit()["faults"])
 def test_highwater_map_substitution(self):
    self.env["payload"]["highwaters"]={"custodian-0":100};self.resign()
    self.assertIn("ESCROW_HIGHWATERS_MISMATCH",self.audit()["faults"])
 def test_row_count_substitution(self):
    self.env["payload"]["row_count"]=0;self.resign()
    self.assertIn("ESCROW_ROW_COUNT_MISMATCH",self.audit()["faults"])
 def test_ancestry_divergence(self):
    self.local=copy.deepcopy(self.local)
    self.local["rows"][0]["nonce"]="f"*64
    self.assertIn("LOCAL_ROW_HASH_INVALID",self.audit()["faults"])
 def test_escrow_ledger_corruption(self):
    self.latest["rows"][0]["nonce"]="f"*64
    self.assertIn("RETAINED_ROW_HASH_INVALID",self.audit()["faults"])
 def test_local_ahead_detected(self):
    self.local,self.latest=self.latest,self.local
    self.assertIn("LOCAL_LEDGER_AHEAD_OF_RETAINED",self.audit()["faults"])
 def test_unavailable_fork_data(self):
    def offline(url):raise OSError("offline")
    self.assertIn("COMPLETE_COMPETING_FORKS_NOT_OBSERVED",self.audit(offline)["faults"])
 def test_deterministic_evidence_digest(self):
    x=self.audit();expected=x.pop("evidence_sha256")
    self.assertEqual(m.digest(x),expected)
if __name__=="__main__":unittest.main()
