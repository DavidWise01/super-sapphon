#!/usr/bin/env python3
"""SAPPHON-241 complete fork readback, ancestry and anti-promotion tests."""
import copy,hashlib,json,pathlib,unittest
import sapphon_241_full_fork_readback as m
ROOT=pathlib.Path(__file__).resolve().parent.parent/"qualification"

def manifest():
    return json.loads((ROOT/"sapphon-241-remote-manifest.json").read_text())
def fetch(url):
    filename=url.split("/")[-1].split("?")[0]
    return {"status":200,"bytes":(ROOT/filename).read_bytes()}

class Tests(unittest.TestCase):
 def test_two_full_forks(self):
    r=m.assess(manifest(),fetch)
    self.assertEqual(r["complete_branches_verified"],2)
    self.assertEqual(len(r["forks_retained"]),1)
    self.assertEqual(len(r["forks_retained"][0]["heads"]),2)
    self.assertFalse(r["recovery_authorized"])
 def test_exact_digest_pins(self):
    for t in manifest():
        data=(ROOT/t["url"].split("/")[-1]).read_bytes()
        self.assertEqual(hashlib.sha256(data).hexdigest(),t["expected_byte_sha256"])
 def test_one_owned_ancestry(self):
    r=m.assess(manifest(),fetch)
    self.assertEqual(len(r["declared_ancestry_roots"]),1)
    self.assertEqual(r["independently_authenticated_witnesses"],0)
 def test_altered_byte_pin(self):
    t=manifest();t[0]["expected_byte_sha256"]="0"*64
    self.assertIn("REMOTE_BYTE_DIGEST_MISMATCH",m.assess(t,fetch)["blockers"])
 def test_altered_branch_pin(self):
    t=manifest();t[0]["expected_branch_sha256"]="0"*64
    self.assertIn("BRANCH_DIGEST_MISMATCH",m.assess(t,fetch)["blockers"])
 def test_mutated_record(self):
    t=manifest()
    def broken(url):
        p=json.loads(fetch(url)["bytes"])
        if "alpha" in url:p["records"][-1]["payload"]["value"]="tampered"
        return {"status":200,"bytes":m.canonical(p)}
    self.assertIn("RECORD_DIGEST_INVALID",m.assess(t,broken)["blockers"])
 def test_bad_previous_record(self):
    p=json.loads((ROOT/"sapphon-241-alpha.json").read_text())
    p["records"][1]["previous_sha256"]="f"*64
    self.assertIn("RECORD_PREDECESSOR_INVALID",m.validate_fork(p))
 def test_missing_remote(self):
    def missing(url):raise OSError("offline")
    self.assertIn("REMOTE_FETCH_FAILED_OSError",m.assess(manifest(),missing)["blockers"])
 def test_private_url_blocked(self):
    t=manifest();t[0]["url"]="https://127.0.0.1/a"
    self.assertEqual(m.assess(t,fetch)["complete_branches_verified"],1)
 def test_duplicate_target(self):
    t=manifest();t[1]["id"]=t[0]["id"]
    self.assertIn("DUPLICATE_OR_INVALID_TARGET_ID",m.assess(t,fetch)["blockers"])
 def test_malformed_branch(self):
    p=json.loads((ROOT/"sapphon-241-alpha.json").read_text())
    del p["records"]
    self.assertIn("FORK_SCHEMA_INVALID",m.validate_fork(p))
 def test_sequence_mismatch(self):
    p=json.loads((ROOT/"sapphon-241-alpha.json").read_text())
    p["sequence"]=3
    self.assertIn("FORK_RECORD_COUNT_INVALID",m.validate_fork(p))
 def test_single_branch_does_not_prove_fork(self):
    r=m.assess(manifest()[:1],fetch)
    self.assertIn("TARGET_INVENTORY_INVALID",r["blockers"])
 def test_three_claimed_domains_are_not_witnesses(self):
    t=manifest()
    third=dict(t[1],id="third",url=t[1]["url"]+"?x=1",ancestry_root="claimed-other")
    t.append(third);t[0]["ancestry_root"]="claimed-first";t[1]["ancestry_root"]="claimed-second"
    r=m.assess(t,fetch)
    self.assertEqual(len(r["declared_ancestry_roots"]),3)
    self.assertEqual(r["independently_authenticated_witnesses"],0)
 def test_branch_retained_in_report(self):
    r=m.assess(manifest(),fetch)
    self.assertEqual(r["observations"][0]["branch"]["fork_id"],"branch-alpha")
    self.assertEqual(r["observations"][1]["branch"]["fork_id"],"branch-beta")
 def test_deterministic_result_digest(self):
    r=m.assess(manifest(),fetch);h=r.pop("evidence_sha256")
    self.assertEqual(h,m.digest(r))
if __name__=="__main__":unittest.main()
