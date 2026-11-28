#!/usr/bin/env python3
"""SAPPHON-239 synthetic replay, fork and dual-key rotation regressions."""
import base64,copy,json,pathlib,unittest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
import sapphon_239_replay_rotation_forks as m
from test_sapphon_236_detached_checkpoint import checkpoint

def make_chain(rotated=False):
    old_key=Ed25519PrivateKey.generate()
    newer_key=Ed25519PrivateKey.generate() if rotated else old_key
    old,_,_=checkpoint([],0,None,old_key)
    new,_,_=checkpoint([],1,old,newer_key)
    return old,new,old_key,newer_key

def rotation(old,new,old_key,new_key):
    p={"schema":m.ROTATION_SCHEMA,"custodian_id":old["payload"]["custodian_id"],
       "previous_checkpoint_sha256":m.sha(old),"next_checkpoint_sha256":m.sha(new),
       "old_key_sha256":m.fingerprint(old["public_key_pem"]),
       "new_key_sha256":m.fingerprint(new["public_key_pem"])}
    return {"payload":p,
            "old_signature_base64":base64.b64encode(old_key.sign(m.canonical(p))).decode(),
            "new_signature_base64":base64.b64encode(new_key.sign(m.canonical(p))).decode()}

class Tests(unittest.TestCase):
 def test_regular_chain_held(self):
    a,b,_,_=make_chain()
    v=m.assess([a,b])
    self.assertEqual(v["transitions"][0]["faults"],[])
    self.assertFalse(v["recovery_authorized"])
 def test_dual_signed_rotation_accepted_locally(self):
    a,b,k1,k2=make_chain(True)
    v=m.assess([a,b],rotations=[rotation(a,b,k1,k2)])
    self.assertEqual(v["transitions"][0]["faults"],[])
    self.assertEqual(v["independently_authenticated_witnesses"],0)
 def test_rotation_without_dual_authorization_rejected(self):
    a,b,_,_=make_chain(True)
    self.assertIn("SIGNER_ROTATION_DUAL_AUTHORIZATION_MISSING",m.assess([a,b])["blockers"])
 def test_wrong_rotation_old_signature(self):
    a,b,k1,k2=make_chain(True)
    rot=rotation(a,b,k1,k2)
    rot["old_signature_base64"]=base64.b64encode(bytes(64)).decode()
    self.assertIn("OLD_SIGNER_ROTATION_SIGNATURE_INVALID",m.assess([a,b],rotations=[rot])["blockers"])
 def test_wrong_rotation_new_signature(self):
    a,b,k1,k2=make_chain(True)
    rot=rotation(a,b,k1,k2)
    rot["new_signature_base64"]=base64.b64encode(bytes(64)).decode()
    self.assertIn("NEW_SIGNER_ROTATION_SIGNATURE_INVALID",m.assess([a,b],rotations=[rot])["blockers"])
 def test_binding_swapped(self):
    a,b,k1,k2=make_chain(True)
    rot=rotation(a,b,k1,k2)
    rot["payload"]["next_checkpoint_sha256"]="0"*64
    self.assertIn("ROTATION_CHECKPOINT_BINDING_INVALID",m.assess([a,b],rotations=[rot])["blockers"])
 def test_same_checkpoint_replayed(self):
    a,b,_,_=make_chain()
    v=m.assess([a,b,b])
    self.assertIn("CHECKPOINT_REPLAY_OBSERVED",v["blockers"])
 def test_reversed_sequence(self):
    a,b,_,_=make_chain()
    v=m.assess([b,a])
    self.assertIn("CHECKPOINT_SEQUENCE_NOT_INCREASING",v["blockers"])
 def test_valid_same_counter_signed_fork_preserved(self):
    a,b,_,_=make_chain()
    alt_key=Ed25519PrivateKey.generate()
    other,_,_=checkpoint([],1,a,alt_key)
    v=m.assess([a,b,other])
    self.assertEqual(len(v["forks_retained"]),1)
    self.assertEqual(len(v["forks_retained"][0]["competing_checkpoint_sha256"]),2)
    self.assertEqual(v["reconciliation"],"NO_WINNER_SELECTED")
 def test_replay_across_restart_state(self):
    a,b,_,_=make_chain()
    first=m.assess([a,b])
    state=first["replay_state_proposal"]
    second=m.assess([b],previous_state=state)
    self.assertIn("CHECKPOINT_REPLAY_OBSERVED",second["blockers"])
    self.assertFalse(second["replay_state_externally_committed"])
 def test_extension_from_persisted_state(self):
    a,b,key,_=make_chain()
    first=m.assess([a,b])
    future,_,_=checkpoint([],2,b,key)
    v=m.assess([future],previous_state=first["replay_state_proposal"])
    self.assertNotIn("NEW_SESSION_PREDECESSOR_MISMATCH",v["blockers"])
 def test_divergent_restart_prefix(self):
    a,b,_,_=make_chain()
    state=m.assess([a,b])["replay_state_proposal"]
    other,_,_=checkpoint([],2,a)
    self.assertIn("NEW_SESSION_PREDECESSOR_MISMATCH",m.assess([other],state)["blockers"])
 def test_tampered_checkpoint(self):
    a,b,_,_=make_chain()
    b["payload"]["checkpoint_sequence"]=9
    self.assertIn("CHECKPOINT_SIGNATURE_INVALID",m.assess([a,b])["blockers"])
 def test_invalid_state(self):
    a,b,_,_=make_chain()
    self.assertIn("PREVIOUS_STATE_INVALID",m.assess([a,b],{})["blockers"])
 def test_no_history(self):
    self.assertIn("HISTORY_INVENTORY_INVALID",m.assess([])["blockers"])
 def test_report_sha(self):
    a,b,_,_=make_chain()
    v=m.assess([a,b]);h=v.pop("evidence_sha256")
    self.assertEqual(h,m.sha(v))
if __name__=="__main__":unittest.main()
