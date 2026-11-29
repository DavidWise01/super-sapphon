#!/usr/bin/env python3
"""SAPPHON-251: 16 append-only nonce ledger and replay/rollback regressions."""
import base64,copy,unittest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
import sapphon_251_nonce_persistence as m
import sapphon_250_fresh_escrow_challenge as prior

def fixture(n=3,sequence=7,nonce_offset=0):
    signing=[];requests=[];responses=[];keys={};pins={}
    for index in range(n):
        ident="custodian-"+str(index)
        sk=Ed25519PrivateKey.generate();signing.append(sk)
        pem=sk.public_key().public_bytes(Encoding.PEM,PublicFormat.SubjectPublicKeyInfo).decode()
        keys[ident]={"public_key_pem":pem,"key_sha256":prior.fingerprint(pem),
                     "ancestry_root":"source-owned-"+str(index),
                     "enrollment_reference":"local-synthetic-test"}
        pins[ident]=keys[ident]["key_sha256"]
        nonce=format(nonce_offset+index+1,"064x")
        request={"custodian_id":ident,"nonce":nonce,
                 "escrow_receipt_sha256":"a"*64,"minimum_sequence":sequence}
        payload={"schema":prior.SCHEMA,"custodian_id":ident,"nonce":nonce,
                 "escrow_receipt_sha256":"a"*64,"checkpoint_sequence":sequence,
                 "fork_a_sha256":"b"*64,"fork_b_sha256":"c"*64,
                 "challenge_session_id":"session-"+str(nonce_offset)+"-"+str(index)}
        requests.append(request)
        responses.append({"payload":payload,
              "signature_base64":base64.b64encode(sk.sign(prior.canonical(payload))).decode()})
    return requests,responses,keys,pins,signing

def second_round(first,offset=50,sequence=8):
    requests,responses,keys,pins=copy.deepcopy(first[:4])\n    signing=first[4]
    for i,c in enumerate(requests):
        nonce=format(offset+i+1,"064x")
        c["nonce"]=nonce;c["minimum_sequence"]=sequence
        p=responses[i]["payload"];p["nonce"]=nonce;p["checkpoint_sequence"]=sequence
        p["challenge_session_id"]="new-session-"+str(offset+i)
        responses[i]["signature_base64"]=base64.b64encode(signing[i].sign(prior.canonical(p))).decode()
    return requests,responses,keys,pins,signing

class Tests(unittest.TestCase):
    def setUp(self):
        self.first=fixture()
    def run_assess(self,round=None,ledger=None,pins=None):
        q,r,k,original_pins,_=round or self.first
        return m.assess(q,r,k,ledger,original_pins if pins is None else pins)
    def test_first_valid_append(self):
        result=self.run_assess()
        self.assertTrue(result["local_append_qualified"],result["faults"])
        self.assertEqual(len(result["proposed_ledger"]["rows"]),3)
    def test_ledger_verifies_hash_chain(self):
        result=self.run_assess()
        faults,_=m.verify_ledger(result["proposed_ledger"])
        self.assertEqual(faults,[])
    def test_second_process_reuses_saved_state(self):
        state=self.run_assess()["proposed_ledger"]
        result=self.run_assess(second_round(self.first),state)
        self.assertTrue(result["local_append_qualified"],result["faults"])
        self.assertEqual(len(result["proposed_ledger"]["rows"]),6)
    def test_previous_nonce_replay_rejected(self):
        state=self.run_assess()["proposed_ledger"]
        output=self.run_assess(self.first,state)
        self.assertIn("PERSISTED_NONCE_REPLAY",output["faults"])
        self.assertEqual(output["proposed_ledger"],state)
    def test_previous_highwater_rollback(self):
        state=self.run_assess()["proposed_ledger"]
        newer=second_round(self.first,50,6)
        output=self.run_assess(newer,state)
        self.assertIn("HIGHWATER_ROLLBACK",output["faults"])
    def test_key_pin_not_present(self):
        output=self.run_assess(pins={})
        self.assertIn("OUT_OF_BAND_PIN_MISSING",output["faults"])
        self.assertFalse(output["local_append_qualified"])
    def test_key_pin_mismatch(self):
        pins=dict(self.first[3]);pins["custodian-0"]="0"*64
        self.assertIn("OUT_OF_BAND_PIN_CONFLICT",self.run_assess(pins=pins)["faults"])
    def test_tampered_signature(self):
        damaged=(*copy.deepcopy(self.first[:4]),self.first[4])
        damaged[1][0]["signature_base64"]=base64.b64encode(bytes(64)).decode()
        self.assertIn("CHALLENGE_RESPONSE_SIGNATURE_INVALID",self.run_assess(damaged)["faults"])
    def test_rewritten_ledger_row_detected(self):
        state=self.run_assess()["proposed_ledger"]
        state["rows"][0]["nonce"]="f"*64
        self.assertIn("ROW_HASH_INVALID",self.run_assess(second_round(self.first),state)["faults"])
    def test_ledger_ancestry_broken(self):
        state=self.run_assess()["proposed_ledger"]
        state["rows"][1]["parent_sha256"]="f"*64
        self.assertIn("ROW_ANCESTRY_BROKEN",self.run_assess(second_round(self.first),state)["faults"])
    def test_ledger_head_changed(self):
        state=self.run_assess()["proposed_ledger"]
        state["head_sha256"]="f"*64
        self.assertIn("LEDGER_HEAD_INVALID",self.run_assess(second_round(self.first),state)["faults"])
    def test_ledger_highwater_forged(self):
        state=self.run_assess()["proposed_ledger"]
        state["highwaters"]["custodian-0"]=1
        self.assertIn("LEDGER_HIGHWATER_INVALID",self.run_assess(second_round(self.first),state)["faults"])
    def test_capacity_failure_no_overwrite(self):
        state=self.run_assess()["proposed_ledger"]
        old=m.MAX_ROWS;m.MAX_ROWS=3
        try:
            output=self.run_assess(second_round(self.first),state)
            self.assertIn("APPEND_CAPACITY_EXCEEDED",output["faults"])
            self.assertEqual(output["proposed_ledger"],state)
        finally:m.MAX_ROWS=old
    def test_invalid_ledger(self):
        self.assertIn("LEDGER_SCHEMA_INVALID",self.run_assess(ledger={})["faults"])
    def test_zero_independent_witnesses(self):
        x=self.run_assess()
        self.assertEqual(x["independently_authenticated_witnesses"],0)
        self.assertFalse(x["recovery_authorized"])
        self.assertEqual(x["decision"],"HOLD")
    def test_evidence_digest(self):
        x=self.run_assess();h=x.pop("evidence_sha256")
        self.assertEqual(h,m.digest(x))
if __name__=="__main__":unittest.main()
