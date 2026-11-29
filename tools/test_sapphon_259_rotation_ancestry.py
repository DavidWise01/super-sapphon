#!/usr/bin/env python3
"""SAPPHON-259: 16 synthetic key rotation, rename, epoch, equivocation cases."""
import base64,copy,unittest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
import sapphon_259_rotation_ancestry as m
from test_sapphon_255_partition_highwater import make_claims
from test_sapphon_252_nonce_escrow_rollback import manifest,fetch

def resign(record,key):
    p=record["receipt"]["payload"]
    record["receipt"]["signature_base64"]=base64.b64encode(
      key.sign(m.canon(p))).decode()
def fixture():
    first,nonce,oldkey=make_claims()
    old=copy.deepcopy(first[0]);root=old["claimed_ancestry_root"]
    contradictory=copy.deepcopy(old)
    contradictory["receipt"]["payload"]["ledger_sha256"]="f"*64
    resign(contradictory,oldkey)
    newkey=Ed25519PrivateKey.generate()
    newpem=newkey.public_key().public_bytes(Encoding.PEM,PublicFormat.SubjectPublicKeyInfo).decode()
    successor=copy.deepcopy(old)
    successor["custodian_id"]="source-owner-renamed-successor"
    successor["receipt"]["payload"]["claimed_custodian"]=successor["custodian_id"]
    successor["receipt"]["payload"]["claimed_retention_epoch"]=2
    successor["receipt"]["payload"]["row_count"]=7
    successor["advertised_sequence"]=7
    successor["receipt"]["public_key_pem"]=newpem
    successor["key_pin"]=m.hashlib.sha256(newpem.encode()).hexdigest()
    resign(successor,newkey)
    stages=[[old],[contradictory],[successor]]
    payload={"schema":m.SCHEMA,
       "old_custodian_id":old["custodian_id"],
       "new_custodian_id":successor["custodian_id"],
       "old_receipt_sha256":m.digest(contradictory["receipt"]),
       "new_receipt_sha256":m.digest(successor["receipt"]),
       "new_escrow_epoch":2,"source_ancestry_root":root}
    declaration={"payload":payload,
      "old_public_key_pem":old["receipt"]["public_key_pem"],
      "new_public_key_pem":newpem,
      "old_signature_base64":base64.b64encode(oldkey.sign(m.canon(payload))).decode(),
      "new_signature_base64":base64.b64encode(newkey.sign(m.canon(payload))).decode()}
    return stages,[declaration],nonce,oldkey,newkey

class Tests(unittest.TestCase):
 def setUp(self):
    self.stages,self.rotations,self.nonce,self.oldkey,self.newkey=fixture()
    self.forks=manifest()
 def audit(self,fetcher=fetch):
    return m.assess(self.stages,self.rotations,self.nonce,self.forks,fetcher)
 def test_valid_dual_signed_lineage(self):
    result=self.audit()
    self.assertTrue(result["all_rotation_declarations"][0]["signature_pair_valid"],result["faults"])
    self.assertEqual(result["source_owned_rotation_lineage"]["source-owner-renamed-successor"],"source-owner-negative-control")
 def test_old_equivocation_retained(self):
    self.assertEqual(len(self.audit()["historical_equivocation_by_ancestry"]["source-owner-negative-control"]),1)
 def test_successor_inherits_historical_taint(self):
    self.assertTrue(self.audit()["successor_historical_taint"]["source-owner-renamed-successor"])
 def test_old_signature_tampered(self):
    self.rotations[0]["old_signature_base64"]="invalid"
    self.assertIn("OLD_SIGNER_ROTATION_SIGNATURE_INVALID",self.audit()["faults"])
 def test_new_signature_tampered(self):
    self.rotations[0]["new_signature_base64"]="invalid"
    self.assertIn("NEW_SIGNER_ROTATION_SIGNATURE_INVALID",self.audit()["faults"])
 def test_claimed_new_epoch_not_advanced(self):
    self.rotations[0]["payload"]["new_escrow_epoch"]=1
    self._resign()
    self.assertIn("ROTATION_EPOCH_NOT_ADVANCED",self.audit()["faults"])
 def test_wrong_old_receipt_pin(self):
    self.rotations[0]["payload"]["old_receipt_sha256"]="0"*64
    self._resign()
    self.assertIn("ROTATION_RECEIPT_BINDING_INVALID",self.audit()["faults"])
 def test_wrong_new_receipt_pin(self):
    self.rotations[0]["payload"]["new_receipt_sha256"]="0"*64
    self._resign()
    self.assertIn("ROTATION_RECEIPT_BINDING_INVALID",self.audit()["faults"])
 def test_changed_provenance_root(self):
    self.rotations[0]["payload"]["source_ancestry_root"]="changed-claimed-root"
    self._resign()
    self.assertIn("ROTATION_ANCESTRY_ROOT_CHANGED",self.audit()["faults"])
 def test_changed_new_enrolled_key(self):
    self.rotations[0]["new_public_key_pem"]=self.rotations[0]["old_public_key_pem"]
    self.assertIn("ROTATION_KEY_ANCESTRY_MISMATCH",self.audit()["faults"])
 def test_duplicate_rotation_replay(self):
    self.rotations.append(copy.deepcopy(self.rotations[0]))
    self.assertIn("ROTATION_DECLARATION_REPLAY",self.audit()["faults"])
 def test_missing_new_receipt(self):
    self.stages=self.stages[:2]
    self.assertIn("ROTATION_ENDPOINT_RECEIPT_MISSING",self.audit()["faults"])
 def test_missing_first_fork(self):
    self.forks=self.forks[1:]
    self.assertIn("TWO_COMPLETE_FORK_HISTORIES_REQUIRED",self.audit()["faults"])
 def test_missing_second_fork(self):
    self.forks=self.forks[:1]
    self.assertIn("TWO_COMPLETE_FORK_HISTORIES_REQUIRED",self.audit()["faults"])
 def test_no_recovery_no_external_witness(self):
    x=self.audit()
    self.assertFalse(x["recovery_authorized"])
    self.assertFalse(x["lock_cleared"])
    self.assertEqual(x["independently_authenticated_witnesses"],0)
    for item in x["all_stage_evidence"]:
        f=item["full_source_audit"]["complete_remote_fork_readback"]
        self.assertEqual(f["complete_branches_verified"],2)
        self.assertEqual(len(f["forks_retained"]),1)
 def test_evidence_hash(self):
    r=self.audit();h=r.pop("evidence_sha256")
    self.assertEqual(h,m.digest(r))
 def _resign(self):
    p=self.rotations[0]["payload"]
    self.rotations[0]["old_signature_base64"]=base64.b64encode(self.oldkey.sign(m.canon(p))).decode()
    self.rotations[0]["new_signature_base64"]=base64.b64encode(self.newkey.sign(m.canon(p))).decode()
if __name__=="__main__":unittest.main()
