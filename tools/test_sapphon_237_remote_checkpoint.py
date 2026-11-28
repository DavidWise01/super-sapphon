#!/usr/bin/env python3
"""SAPPHON-237 remote signed checkpoint and ancestry tests."""
import hashlib
import json
import tempfile
import unittest
from pathlib import Path
import sapphon_235_local_highwater as journal
import sapphon_237_remote_checkpoint as m
from test_sapphon_236_detached_checkpoint import checkpoint

class Tests(unittest.TestCase):
 def setUp(self):
    self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
    path=Path(self.tmp.name)/"journal"
    journal.append(path,"1"*64,"alpha",0)
    self.first=journal.read_rows(path)
    journal.append(path,"2"*64,"alpha",1)
    self.full=journal.read_rows(path)
    self.signed,self.anchor,_=checkpoint(self.full)
    self.raw=m.canon(self.signed)
    self.url="https://raw.githubusercontent.com/owner/repo/commit/checkpoint.json"
 def target(self,expected=None,root="owner/repo",url=None):
    return {"id":"checkpoint-a","url":url or self.url,"ancestry_root":root,
            "expected_sha256":expected,"anchor":self.anchor,"prior_checkpoint":None}
 def fetch(self,url):
    return {"status":200,"bytes":self.raw}
 def test_signed_match_still_hold(self):
    v=m.assess(self.full,[self.target()],self.fetch)
    self.assertEqual(v["observations"][0]["checkpoint_relation"],"CHECKPOINT_BYTES_MATCH")
    self.assertFalse(v["recovery_authorized"])
 def test_signed_rollback_detected(self):
    v=m.assess(self.first,[self.target()],self.fetch)
    self.assertEqual(v["observations"][0]["checkpoint_relation"],"LOCAL_WHOLE_LEDGER_ROLLBACK_DETECTED")
 def test_fork_detected(self):
    p=Path(self.tmp.name)/"other"
    journal.append(p,"1"*64,"alpha",0);journal.append(p,"3"*64,"alpha",1)
    v=m.assess(journal.read_rows(p),[self.target()],self.fetch)
    self.assertEqual(v["observations"][0]["checkpoint_relation"],"DIVERGENT_HISTORY_DETECTED")
 def test_remote_byte_hash(self):
    v=m.assess(self.full,[self.target(hashlib.sha256(self.raw).hexdigest())],self.fetch)
    self.assertEqual(v["remote_bytes_observed"],1)
 def test_byte_hash_mismatch(self):
    v=m.assess(self.full,[self.target("0"*64)],self.fetch)
    self.assertIn("REMOTE_EXPECTED_DIGEST_MISMATCH",v["blockers"])
 def test_forged_signature(self):
    self.signed["payload"]["ledger_rows"]=0
    self.raw=m.canon(self.signed)
    v=m.assess(self.full,[self.target()],self.fetch)
    self.assertIn("CHECKPOINT_SIGNATURE_INVALID",v["blockers"])
 def test_other_anchor_rejected(self):
    t=self.target();t["anchor"]=dict(self.anchor,public_key_sha256="0"*64)
    v=m.assess(self.full,[t],self.fetch)
    self.assertIn("CHECKPOINT_ANCHOR_MISMATCH",v["blockers"])
 def test_plain_markdown_not_checkpoint(self):
    self.raw=b"# SAPPHON-236\nowner evidence"
    v=m.assess(self.full,[self.target()],self.fetch)
    self.assertIn("REMOTE_CHECKPOINT_JSON_INVALID",v["blockers"])
 def test_json_noncheckpoint(self):
    self.raw=b'{"not":"a checkpoint"}'
    v=m.assess(self.full,[self.target()],self.fetch)
    self.assertIn("CHECKPOINT_ENVELOPE_INVALID",v["blockers"])
 def test_same_ancestry_two_urls(self):
    a=self.target();b=self.target(url="https://github.com/owner/repo/raw/commit/x")
    b["id"]="checkpoint-b"
    v=m.assess(self.full,[a,b],self.fetch)
    self.assertEqual(len(v["declared_ancestry_groups"]),1)
    self.assertEqual(v["independently_authenticated_witnesses"],0)
 def test_different_claimed_ancestry_not_independence(self):
    a=self.target();b=self.target(root="other")
    b["id"]="checkpoint-b"
    v=m.assess(self.full,[a,b],self.fetch)
    self.assertEqual(len(v["declared_ancestry_groups"]),2)
    self.assertEqual(v["independently_authenticated_witnesses"],0)
 def test_missing_remote(self):
    def fail(url):raise OSError("unavailable")
    self.assertIn("REMOTE_READBACK_FAILED_OSError",m.assess(self.full,[self.target()],fail)["blockers"])
 def test_private_url_rejected(self):
    v=m.assess(self.full,[self.target(url="https://127.0.0.1/a")],self.fetch)
    self.assertEqual(v["remote_bytes_observed"],0)
 def test_no_targets(self):
    self.assertIn("TARGET_INVENTORY_INVALID",m.assess(self.full,[],self.fetch)["blockers"])
 def test_duplicate_id(self):
    t=self.target()
    self.assertIn("TARGET_ID_DUPLICATE_OR_INVALID",m.assess(self.full,[t,t],self.fetch)["blockers"])
 def test_bounded_targets(self):
    self.assertIn("TARGET_INVENTORY_INVALID",m.assess(self.full,[{}]*9,self.fetch)["blockers"])
 def test_report_digest(self):
    v=m.assess(self.full,[self.target()],self.fetch);h=v.pop("evidence_sha256")
    self.assertEqual(h,m.sha(v))
if __name__=="__main__":unittest.main()
