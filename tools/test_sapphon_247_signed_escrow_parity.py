#!/usr/bin/env python3
"""SAPPHON-247 signed-escrow, highwater and fork parity regression cases."""
import base64,copy,json,pathlib,unittest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
import sapphon_247_signed_escrow_parity as m
import sapphon_246_remote_fork_highwater as highwater
ROOT=pathlib.Path(__file__).resolve().parent.parent/"qualification"

def manifest():return json.loads((ROOT/"sapphon-241-remote-manifest.json").read_text())
def fetch(url):return {"status":200,"bytes":(ROOT/url.split("/")[-1]).read_bytes()}
def make_receipt(manifest_data,seq,key,nonce,prior=None):
    observed=m.remote.assess(manifest_data,fetch)
    forkmap={x["id"]:x["bytes_sha256"] for x in observed["observations"] if x["branch"] is not None}
    pem=key.public_key().public_bytes(Encoding.PEM,PublicFormat.SubjectPublicKeyInfo).decode()
    p={"schema":m.SCHEMA,"custodian_id":"source-owned-mock-escrow",
       "escrow_sequence":seq,
       "previous_escrow_sha256":m.digest(prior) if prior is not None else None,
       "challenge_nonce":nonce,"fork_digests":forkmap,
       "checkpoint_state_sha256":m.digest({"epoch":seq,"fork_digests":forkmap}),
       "retention_reference":"source-owned-escrow-fixture"}
    return {"payload":p,"public_key_pem":pem,
       "signature_base64":base64.b64encode(key.sign(m.canonical(p))).decode()}
def state_at(epoch):
    base=highwater.qualify(manifest(),0,"1"*64,fetcher=fetch)
    st=base["proposed_local_state"]
    if epoch==0:return st
    more=highwater.qualify(manifest(),epoch,format(epoch+1,"064x"),st,fetch)
    return more["proposed_local_state"]
class Tests(unittest.TestCase):
 def setUp(self):
    self.m=manifest();self.key=Ed25519PrivateKey.generate();self.nonce="a"*64
    self.r=make_receipt(self.m,0,self.key,self.nonce)
    self.pin=m.hashlib.sha256(self.r["public_key_pem"].encode()).hexdigest()
    self.state=state_at(0)
 def run_case(self,old=None,fetcher=fetch):
    return m.assess(self.m,self.r,self.pin,self.nonce,self.state,old,fetcher)
 def test_signed_escrow_local_match_still_hold(self):
    x=self.run_case()
    self.assertTrue(x["escrow_signature_valid"])
    self.assertEqual(x["fork_bytes_verified"],2)
    self.assertEqual(x["parity_faults"],[])
    self.assertFalse(x["recovery_authorized"])
 def test_still_zero_witnesses(self):
    self.assertEqual(self.run_case()["independently_authenticated_witnesses"],0)
 def test_local_rollback_against_escrow(self):
    self.r=make_receipt(self.m,1,self.key,self.nonce)
    self.assertIn("LOCAL_ROLLBACK_RELATIVE_TO_SIGNED_ESCROW",self.run_case()["parity_faults"])
 def test_local_ahead_unanchored(self):
    self.state=state_at(1)
    self.assertIn("LOCAL_AHEAD_OF_ESCROW_UNANCHORED",self.run_case()["parity_faults"])
 def test_signer_key_pin_mismatch(self):
    self.pin="f"*64
    self.assertIn("ESCROW_SIGNER_KEY_PIN_MISMATCH",self.run_case()["parity_faults"])
 def test_tampered_receipt_signature(self):
    self.r["payload"]["fork_digests"]["branch-alpha"]="f"*64
    self.assertIn("ESCROW_SIGNATURE_INVALID",self.run_case()["parity_faults"])
 def test_challenge_nonce_mismatch(self):
    self.nonce="b"*64
    self.assertIn("ESCROW_CHALLENGE_MISMATCH_OR_REPLAY",self.run_case()["parity_faults"])
 def test_retained_branch_removed(self):
    del self.state["fork_head_digests"]["branch-beta"]
    self.assertIn("LOCAL_FORK_INVENTORY_MISMATCH",self.run_case()["parity_faults"])
 def test_local_head_substituted(self):
    self.state["fork_head_digests"]["branch-alpha"]["bytes_sha256"]="f"*64
    self.assertIn("LOCAL_FORK_BYTE_PARITY_MISMATCH",self.run_case()["parity_faults"])
 def test_broken_escrow_chain(self):
    first=self.r
    self.r=make_receipt(self.m,1,self.key,self.nonce,first)
    self.r["payload"]["previous_escrow_sha256"]="0"*64
    self.r["signature_base64"]=base64.b64encode(self.key.sign(m.canonical(self.r["payload"]))).decode()
    self.assertIn("ESCROW_CHAIN_BROKEN",self.run_case(first)["parity_faults"])
 def test_replayed_escrow_sequence(self):
    first=self.r
    self.r=make_receipt(self.m,0,self.key,self.nonce,first)
    self.assertIn("ESCROW_SEQUENCE_REPLAY",self.run_case(first)["parity_faults"])
 def test_escrow_key_rotation_unapproved(self):
    old=self.r
    self.r=make_receipt(self.m,1,Ed25519PrivateKey.generate(),self.nonce,old)
    self.pin=m.hashlib.sha256(self.r["public_key_pem"].encode()).hexdigest()
    self.assertIn("ESCROW_KEY_ROTATION_NOT_AUTHORIZED",self.run_case(old)["parity_faults"])
 def test_wrong_remote_bytes(self):
    def mutate(url):return {"status":200,"bytes":fetch(url)["bytes"]+b" "}
    self.assertIn("COMPLETE_REMOTE_FORK_EVIDENCE_MISSING",self.run_case(fetcher=mutate)["parity_faults"])
 def test_malformed_escrow(self):
    self.r={}
    self.assertIn("RECEIPT_ENVELOPE_INVALID",self.run_case()["parity_faults"])
 def test_invalid_local_state(self):
    self.state={}
    self.assertIn("LOCAL_STATE_INVALID",self.run_case()["parity_faults"])
 def test_report_digest_and_fork_preservation(self):
    out=self.run_case()
    self.assertEqual(len(out["remote_fork_observation"]["forks_retained"]),1)
    self.assertEqual(out["reconciliation"],"NO_WINNER_SELECTED")
    h=out.pop("evidence_sha256")
    self.assertEqual(h,m.digest(out))
if __name__=="__main__":unittest.main()
