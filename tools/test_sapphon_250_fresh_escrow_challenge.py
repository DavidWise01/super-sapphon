#!/usr/bin/env python3
"""SAPPHON-250: 16 synthetic challenge, ancestry, and anti-rollback cases."""
import base64,copy,unittest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
import sapphon_250_fresh_escrow_challenge as m

def fixture(n=3,shared=False):
    keys=[Ed25519PrivateKey.generate() for _ in range(1 if shared else n)]
    requests=[];replies=[];inventory={}
    for i in range(n):
        ident="synthetic-custodian-"+str(i)
        key=keys[0] if shared else keys[i]
        pem=key.public_key().public_bytes(Encoding.PEM,PublicFormat.SubjectPublicKeyInfo).decode()
        challenges={"custodian_id":ident,"nonce":format(i+1,"064x"),
            "escrow_receipt_sha256":"a"*64,"minimum_sequence":7}
        payload={"schema":m.SCHEMA,"custodian_id":ident,"nonce":challenges["nonce"],
            "escrow_receipt_sha256":"a"*64,"checkpoint_sequence":7,
            "fork_a_sha256":"b"*64,"fork_b_sha256":"c"*64,
            "challenge_session_id":"mock-session-"+str(i)}
        replies.append({"payload":payload,
            "signature_base64":base64.b64encode(key.sign(m.canonical(payload))).decode()})
        requests.append(challenges)
        inventory[ident]={"public_key_pem":pem,"key_sha256":m.fingerprint(pem),
            "ancestry_root":"source-owned-root" if shared else "claimed-root-"+str(i),
            "enrollment_reference":"source-owned-fixture"}
    return requests,replies,inventory
class Tests(unittest.TestCase):
    def test_valid_three_local_claims_hold(self):
        q,r,k=fixture();v=m.assess(q,r,k)
        self.assertEqual(v["locally_valid_signatures"],3)
        self.assertEqual(v["independently_authenticated_witnesses"],0)
        self.assertFalse(v["recovery_authorized"])
    def test_one_key_three_labels_not_witnesses(self):
        q,r,k=fixture(shared=True);v=m.assess(q,r,k)
        self.assertIn("ONE_SIGNER_MULTIPLE_CUSTODIAN_LABELS",v["blockers"])
        self.assertIn("ONE_ANCESTRY_MULTIPLE_CUSTODIAN_LABELS",v["blockers"])
    def test_tampered_nonce_fails_signature(self):
        q,r,k=fixture();r[0]["payload"]["nonce"]="f"*64
        self.assertIn("CHALLENGE_RESPONSE_SIGNATURE_INVALID",m.assess(q,r,k)["blockers"])
    def test_signed_mismatched_nonce(self):
        q,r,k=fixture();q[0]["nonce"]="f"*64
        self.assertIn("CHALLENGE_BINDING_INVALID",m.assess(q,r,k)["blockers"])
    def test_receipt_digest_swap(self):
        q,r,k=fixture();q[0]["escrow_receipt_sha256"]="f"*64
        self.assertIn("ESCROW_RECEIPT_SUBSTITUTED",m.assess(q,r,k)["blockers"])
    def test_nonce_reused_among_requests(self):
        q,r,k=fixture();q[1]["nonce"]=q[0]["nonce"]
        self.assertIn("CHALLENGE_NONCE_REPLAY",m.assess(q,r,k)["blockers"])
    def test_signature_replacement(self):
        q,r,k=fixture();r[0]["signature_base64"]=base64.b64encode(bytes(64)).decode()
        self.assertIn("CHALLENGE_RESPONSE_SIGNATURE_INVALID",m.assess(q,r,k)["blockers"])
    def test_key_pin_swap(self):
        q,r,k=fixture();k[q[0]["custodian_id"]]["key_sha256"]="0"*64
        self.assertIn("ENROLLED_KEY_PIN_MISMATCH",m.assess(q,r,k)["blockers"])
    def test_highwater_rollback(self):
        q,r,k=fixture();prior={q[0]["custodian_id"]:8}
        self.assertIn("HIGHWATER_ROLLBACK",m.assess(q,r,k,prior)["blockers"])
    def test_equal_highwater_allowed_for_read_only(self):
        q,r,k=fixture();prior={q[0]["custodian_id"]:7}
        self.assertNotIn("HIGHWATER_ROLLBACK",m.assess(q,r,k,prior)["blockers"])
    def test_below_challenge_floor(self):
        q,r,k=fixture();q[0]["minimum_sequence"]=8
        self.assertIn("SEQUENCE_BELOW_CHALLENGE_FLOOR",m.assess(q,r,k)["blockers"])
    def test_missing_key_enrollment(self):
        q,r,k=fixture();k.pop(q[0]["custodian_id"])
        self.assertIn("KEY_ENROLLMENT_MISSING",m.assess(q,r,k)["blockers"])
    def test_duplicate_response(self):
        q,r,k=fixture();r[1]=copy.deepcopy(r[0])
        self.assertIn("DUPLICATE_CUSTODIAN_RESPONSE",m.assess(q,r,k)["blockers"])
    def test_missing_response(self):
        q,r,k=fixture();self.assertIn("CHALLENGE_RESPONSE_INVENTORY_INCOMPLETE",m.assess(q,r[:2],k)["blockers"])
    def test_untrusted_utc_and_transport(self):
        q,r,k=fixture();v=m.assess(q,r,k)
        self.assertIn("ACTUAL_REMOTE_CHALLENGE_TRANSPORT_UNVERIFIED",v["blockers"])
        self.assertIn("AUTHENTICATED_UTC_UNVERIFIED",v["blockers"])
    def test_hash_integrity(self):
        q,r,k=fixture();v=m.assess(q,r,k);h=v.pop("evidence_sha256")
        self.assertEqual(h,m.sha(v))
if __name__=="__main__":unittest.main()
