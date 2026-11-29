#!/usr/bin/env python3
"""SAPPHON-263: 16 signed cycle, replay, disconnected-parent forensics."""
import base64,copy,unittest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
import sapphon_263_rotation_cycle_injection as gate
from test_sapphon_262_multiparent_merge import fixture as phase262,D,ORIGIN,B,C
from test_sapphon_252_nonce_escrow_rollback import manifest,fetch
from sapphon_259_rotation_ancestry import SCHEMA as RSCHEMA

def sign_decl(oldkey,newkey,old,new,old_receipt,new_receipt,epoch,root):
    payload={"schema":RSCHEMA,
        "old_custodian_id":old,"new_custodian_id":new,
        "old_receipt_sha256":gate.digest(old_receipt),
        "new_receipt_sha256":gate.digest(new_receipt),
        "new_escrow_epoch":epoch,
        "source_ancestry_root":root}
    def pem(key):return key.public_key().public_bytes(Encoding.PEM,PublicFormat.SubjectPublicKeyInfo).decode()
    return {"payload":payload,"old_public_key_pem":pem(oldkey),"new_public_key_pem":pem(newkey),
        "old_signature_base64":base64.b64encode(oldkey.sign(gate.canonical(payload))).decode(),
        "new_signature_base64":base64.b64encode(newkey.sign(gate.canonical(payload))).decode()}

def fixture():
    stages,rotations,nonce,akey,bkey,ckey,dkey=phase262()
    root=stages[0][0]["claimed_ancestry_root"]
    # D -> A has valid two signatures, but targets old A receipt at lower epoch;
    # it is a forensically valid CYCLE ATTEMPT, not a qualified parent link.
    cycle=sign_decl(dkey,akey,D,ORIGIN,stages[4][0]["receipt"],stages[1][0]["receipt"],4,root)
    # Reproduce an exact already qualified B -> D rotation.
    replay=copy.deepcopy(rotations[2])
    extra=Ed25519PrivateKey.generate()
    foreign=sign_decl(extra,dkey,"unobserved-E",D,stages[4][0]["receipt"],
                      stages[4][0]["receipt"],4,root)
    return stages,rotations,[cycle,replay,foreign],nonce

class Tests(unittest.TestCase):
 def setUp(self):self.stages,self.rotations,self.attacks,self.nonce=fixture();self.forks=manifest()
 def audit(self,fetcher=fetch):
    return gate.assess(self.stages,self.rotations,self.attacks,self.nonce,
                       self.forks,ORIGIN,[B,C],D,fetcher)
 def test_cycle_attempt_detected(self):
    self.assertIn("ANCESTRY_CYCLE_INJECTION",self.audit()["faults"])
 def test_cycle_pair_signatures_valid(self):
    self.assertTrue(self.audit()["all_injected_rotation_declarations"][0]["dual_signature_valid"])
 def test_cycle_not_promoted(self):
    self.assertFalse(self.audit()["all_injected_rotation_declarations"][0]["promoted_to_qualified_graph"])
 def test_cycle_epoch_receipt_binding_rejected(self):
    f=self.audit()["all_injected_rotation_declarations"][0]["faults"]
    self.assertIn("ROTATION_EPOCH_NOT_ADVANCED",f)
 def test_replay_of_qualified_edge(self):
    self.assertIn("REPLAY_OF_QUALIFIED_ROTATION_EDGE",self.audit()["faults"])
 def test_disconnected_parent_detected(self):
    self.assertIn("UNOBSERVED_ROTATION_ENDPOINT",self.audit()["faults"])
 def test_signed_unqualified_disconnected_claim(self):
    r=self.audit()["all_injected_rotation_declarations"][2]
    self.assertTrue(r["dual_signature_valid"])
    self.assertIn("SIGNED_BUT_UNQUALIFIED_ROTATION_CLAIM",r["faults"])
 def test_replayed_attack_duplicate(self):
    self.attacks.append(copy.deepcopy(self.attacks[0]))
    self.assertIn("DUPLICATED_ATTACK_DECLARATION",self.audit()["faults"])
 def test_forged_old_signature(self):
    self.attacks[0]["old_signature_base64"]="bad"
    self.assertIn("ROTATION_SIGNATURE_PAIR_INVALID",self.audit()["faults"])
 def test_forged_new_signature(self):
    self.attacks[0]["new_signature_base64"]="bad"
    self.assertIn("ROTATION_SIGNATURE_PAIR_INVALID",self.audit()["faults"])
 def test_all_baseline_parents_preserved(self):
    self.assertEqual(set(self.audit()["conserved_qualified_parent_multimap"][D]),{B,C})
 def test_original_historical_conflict_preserved(self):
    self.assertEqual(len(self.audit()["ancestral_signed_equivocation"]),1)
 def test_first_complete_fork_missing(self):
    self.forks=self.forks[1:]
    self.assertIn("BOTH_COMPLETE_FORK_HISTORIES_REQUIRED",self.audit()["faults"])
 def test_second_complete_fork_missing(self):
    self.forks=self.forks[:1]
    self.assertIn("BOTH_COMPLETE_FORK_HISTORIES_REQUIRED",self.audit()["faults"])
 def test_no_recovery_no_independent_witness(self):
    r=self.audit()
    self.assertEqual(r["independently_authenticated_witnesses"],0)
    self.assertFalse(r["recovery_authorized"])
    self.assertFalse(r["lock_cleared"])
    for s in r["complete_baseline_ancestry_retained"]["full_predecessor_qualification"]["all_stage_evidence"]:
        f=s["full_source_audit"]["complete_remote_fork_readback"]
        self.assertEqual(f["complete_branches_verified"],2)
        self.assertEqual(len(f["forks_retained"]),1)
 def test_evidence_hash(self):
    r=self.audit();h=r.pop("evidence_sha256")
    self.assertEqual(h,gate.digest(r))
if __name__=="__main__":unittest.main()
