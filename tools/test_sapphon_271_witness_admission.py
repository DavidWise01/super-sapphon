#!/usr/bin/env python3
"""SAPPHON-271: sixteen three-signature false consensus negative controls."""
import base64,copy,hashlib,unittest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
import sapphon_271_witness_admission as gate
from test_sapphon_270_crossfork_false_convergence import fixture as previous,ORIGIN,EDGES
from test_sapphon_252_nonce_escrow_rollback import manifest,fetch

def fixture():
    snap,common,branches,latest,links,inventory,nonce,stages,rotations,attacks,*_=previous()
    checkpoint=gate.digest(latest["envelope"])
    claims=[];keys=[]
    for i in range(3):
        key=Ed25519PrivateKey.generate();keys.append(key)
        pem=key.public_key().public_bytes(Encoding.PEM,PublicFormat.SubjectPublicKeyInfo).decode()
        payload={"schema":gate.SCHEMA,"challenge_nonce":nonce,
                 "checkpoint_sha256":checkpoint,
                 "claimed_custodian":"source-owned-alias-"+str(i),
                 "claimed_owner_root":"DavidWise01/super-sapphon",
                 "claimed_independent":True,"claimed_retention_epoch":13}
        claims.append({"payload":payload,"public_key_pem":pem,
                       "key_pin":hashlib.sha256(pem.encode()).hexdigest(),
                       "signature_base64":base64.b64encode(key.sign(gate.canon(payload))).decode(),
                       "self_declared_provenance":{"operator":"same-source-owned-fixture","label":str(i)}})
    return snap,common,branches,latest,links,inventory,claims,nonce,stages,rotations,attacks,keys

def resign(witness,key):
    witness["signature_base64"]=base64.b64encode(key.sign(gate.canon(witness["payload"]))).decode()

class Cases(unittest.TestCase):
 def setUp(self):
    (self.snap,self.common,self.branches,self.latest,self.links,self.inventory,
     self.witnesses,self.nonce,self.stages,self.rotations,self.attacks,self.keys)=fixture()
    self.forks=manifest()
 def audit(self,fetcher=fetch):
    return gate.assess(self.snap,self.common,self.branches,self.latest,self.links,
       self.inventory,self.witnesses,self.nonce,self.stages,self.rotations,
       self.attacks,self.forks,ORIGIN,EDGES,fetcher)
 def test_three_valid_source_signatures(self):
    self.assertEqual(self.audit()["cryptographically_valid_source_owned_signatures"],3)
 def test_three_distinct_keys(self):
    self.assertEqual(len(self.audit()["signing_key_pin_groups"]),3)
 def test_three_names_are_not_three_custodians(self):
    self.assertEqual(self.audit()["independently_authenticated_witnesses"],0)
 def test_common_source_owner_fault(self):
    self.assertIn("COMMON_DECLARED_OWNER_ROOT",self.audit()["faults"])
 def test_independence_claim_not_verified(self):
    self.assertIn("CLAIMED_INDEPENDENCE_NOT_EXTERNAL_AUTHENTICATION",self.audit()["faults"])
 def test_absent_external_key_enrollment(self):
    self.assertIn("INDEPENDENT_WITNESS_ENROLLMENT_NOT_PRESENT",self.audit()["faults"])
 def test_duplicate_identity_alias(self):
    self.witnesses[1]["payload"]["claimed_custodian"]=self.witnesses[0]["payload"]["claimed_custodian"]
    resign(self.witnesses[1],self.keys[1])
    self.assertIn("DUPLICATE_CUSTODIAN_IDENTITY",self.audit()["faults"])
 def test_reused_signing_key(self):
    self.witnesses[1]=copy.deepcopy(self.witnesses[0])
    self.witnesses[1]["payload"]["claimed_custodian"]="another-alias"
    resign(self.witnesses[1],self.keys[0])
    self.assertIn("REUSED_SIGNING_KEY",self.audit()["faults"])
 def test_replayed_signed_witness_claim(self):
    self.witnesses[1]=copy.deepcopy(self.witnesses[0])
    self.assertIn("REPLAYED_SIGNED_WITNESS_CLAIM",self.audit()["faults"])
 def test_forged_signature(self):
    self.witnesses[1]["signature_base64"]="bad"
    self.assertIn("WITNESS_SIGNATURE_INVALID",self.audit()["faults"])
 def test_swapped_checkpoint_binding(self):
    self.witnesses[1]["payload"]["checkpoint_sha256"]="f"*64
    resign(self.witnesses[1],self.keys[1])
    self.assertIn("WITNESS_CHECKPOINT_NOT_BOUND",self.audit()["faults"])
 def test_signer_pin_mismatch(self):
    self.witnesses[1]["key_pin"]="f"*64
    self.assertIn("WITNESS_KEY_PIN_MISMATCH",self.audit()["faults"])
 def test_missing_third_signature(self):
    self.witnesses.pop()
    self.assertIn("THREE_SIGNED_WITNESSES_REQUIRED",self.audit()["faults"])
 def test_three_distinct_owner_labels_still_not_independent(self):
    for i,w in enumerate(self.witnesses):
        w["payload"]["claimed_owner_root"]="unproven-organization-"+str(i)
        resign(w,self.keys[i])
    r=self.audit()
    self.assertEqual(r["independently_authenticated_witnesses"],0)
    self.assertEqual(r["independent_admission_gate"],"DENY")
 def test_permanent_conflict_blocks_false_consensus(self):
    r=self.audit()
    self.assertIn("PERMANENT_SIGNED_EQUIVOCATION_BLOCKS_CONSENSUS",r["faults"])
    self.assertEqual(len(r["complete_historical_false_convergence_evidence"][
        "complete_competing_predecessor_archive"]["retained_complete_branch_fork_readbacks"]),2)
 def test_both_complete_forks_hold_digest(self):
    r=self.audit()
    assert r["complete_historical_false_convergence_evidence"]["source_owned_graph_comparison_at_epoch13"]
    for stage in r["complete_historical_false_convergence_evidence"]["source_owned_graph_comparison_at_epoch13"]["full_reconstructed_source_owned_graph"]["full_predecessor_evidence"]["all_stage_evidence"]:
        f=stage["full_source_audit"]["complete_remote_fork_readback"]
        self.assertEqual(f["complete_branches_verified"],2)
        self.assertEqual(len(f["forks_retained"]),1)
    self.assertFalse(r["recovery_authorized"])
    self.assertFalse(r["lock_cleared"])
    self.assertEqual(r["reconciliation"],"NO_WINNER_SELECTED")
    h=r.pop("evidence_sha256");self.assertEqual(h,gate.digest(r))
if __name__=="__main__":unittest.main()
