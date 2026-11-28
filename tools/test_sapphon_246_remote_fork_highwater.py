#!/usr/bin/env python3
"""SAPPHON-246 remote complete-fork parity and local persisted replay tests."""
import copy,json,pathlib,unittest
import sapphon_246_remote_fork_highwater as m
ROOT=pathlib.Path(__file__).resolve().parent.parent/"qualification"
def manifest():return json.loads((ROOT/"sapphon-241-remote-manifest.json").read_text())
def fetch(url):
    return {"status":200,"bytes":(ROOT/url.split("/")[-1]).read_bytes()}

class Tests(unittest.TestCase):
 def start(self,epoch=0,nonce="1"*64,previous=None,targets=None,fetcher=fetch):
    return m.qualify(manifest() if targets is None else targets,epoch,nonce,previous,fetcher)
 def test_two_full_branches(self):
    r=self.start()
    self.assertTrue(r["source_owned_parity_qualified"],r["parity_faults"])
    self.assertEqual(len(r["remote_observation"]["forks_retained"]),1)
    self.assertEqual(r["independently_authenticated_witnesses"],0)
 def test_held_even_if_qualified(self):
    r=self.start();self.assertEqual(r["decision"],"HOLD")
    self.assertFalse(r["recovery_authorized"])
 def test_second_session_local_highwater(self):
    first=self.start()
    second=self.start(1,"2"*64,first["proposed_local_state"])
    self.assertTrue(second["source_owned_parity_qualified"],second["parity_faults"])
    self.assertEqual(second["proposed_local_state"]["epoch"],1)
 def test_same_epoch_rejected(self):
    first=self.start()
    second=self.start(0,"2"*64,first["proposed_local_state"])
    self.assertIn("EPOCH_REPLAY_OR_ROLLBACK",second["parity_faults"])
 def test_prior_epoch_rejected(self):
    first=self.start(2)
    second=self.start(1,"2"*64,first["proposed_local_state"])
    self.assertIn("EPOCH_REPLAY_OR_ROLLBACK",second["parity_faults"])
 def test_nonce_replay_rejected(self):
    first=self.start()
    second=self.start(1,"1"*64,first["proposed_local_state"])
    self.assertIn("CHALLENGE_NONCE_REPLAY",second["parity_faults"])
 def test_local_head_mismatch_rejected(self):
    first=self.start()
    prior=copy.deepcopy(first["proposed_local_state"])
    prior["fork_head_digests"]["branch-alpha"]["record_head_sha256"]="f"*64
    second=self.start(1,"2"*64,prior)
    self.assertIn("RETAINED_FORK_ROLLBACK_OR_MUTATION",second["parity_faults"])
 def test_disappeared_previous_branch(self):
    first=self.start();prior=copy.deepcopy(first["proposed_local_state"])
    prior["fork_head_digests"]["vanished"]={"bytes_sha256":"0"*64}
    second=self.start(1,"2"*64,prior)
    self.assertIn("RETAINED_FORK_DISAPPEARED",second["parity_faults"])
 def test_wrong_remote_pin(self):
    targets=manifest();targets[0]["expected_byte_sha256"]="0"*64
    self.assertIn("COMPLETE_FORK_PARITY_MISSING",self.start(targets=targets)["parity_faults"])
 def test_changed_remote_bytes(self):
    def altered(url):
        raw=fetch(url)["bytes"]
        return {"status":200,"bytes":raw+b" "}
    self.assertIn("COMPLETE_FORK_PARITY_MISSING",self.start(fetcher=altered)["parity_faults"])
 def test_remote_failure(self):
    def failed(url):raise OSError("offline")
    self.assertIn("COMPLETE_FORK_PARITY_MISSING",self.start(fetcher=failed)["parity_faults"])
 def test_one_branch_only(self):
    self.assertIn("COMPLETE_FORK_PARITY_MISSING",self.start(targets=manifest()[:1])["parity_faults"])
 def test_declared_ancestry_switch(self):
    targets=manifest();targets[1]["ancestry_root"]="other-claimed-root"
    self.assertIn("SOURCE_ANCESTRY_CHANGED",self.start(targets=targets)["parity_faults"])
 def test_prior_state_invalid(self):
    self.assertIn("PRIOR_STATE_INVALID",self.start(previous={})["parity_faults"])
 def test_malformed_nonce(self):
    self.assertIn("NONCE_INVALID",self.start(nonce="invalid")["parity_faults"])
 def test_hash_link_report(self):
    r=self.start()
    state=r["proposed_local_state"]
    self.assertEqual(state["last_acquisition_sha256"],r["evidence_sha256"])
    self.assertEqual(r["proposed_state_sha256"],m.sha(state))
if __name__=="__main__":unittest.main()
