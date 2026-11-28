#!/usr/bin/env python3
"""SAPPHON-238: source-owned signed readback continuity and anti-promotion tests."""
import copy
import hashlib
import json
import pathlib
import unittest
import sapphon_238_signed_remote_continuity as m

ROOT=pathlib.Path(__file__).resolve().parent.parent/"qualification"
def fixtures():
    return [json.loads((ROOT/f"sapphon-238-checkpoint-{i}.json").read_text()) for i in range(2)]
def manifest():
    return json.loads((ROOT/"sapphon-238-remote-manifest.json").read_text())
def mock_fetch(url):
    name=url.rsplit("/",1)[-1].split("?",1)[0]
    raw=(ROOT/name).read_bytes()
    return {"status":200,"bytes":raw}

class Tests(unittest.TestCase):
    def test_two_signed_remote_checkpoints(self):
        r=m.check(manifest(),mock_fetch)
        self.assertEqual(r["observed_remote_bytes"],2)
        self.assertEqual(r["signed_checkpoint_count"],2)
        self.assertEqual([x["relation"] for x in r["sessions"]],
           ["SIGNED_CHECKPOINT_CONTINUITY_OBSERVED"]*2)
        self.assertFalse(r["recovery_authorized"])
    def test_actual_pinned_file_digests(self):
        for t in manifest():
            f=(ROOT/t["url"].rsplit("/",1)[-1]).read_bytes()
            self.assertEqual(hashlib.sha256(f).hexdigest(),t["expected_byte_sha256"])
    def test_only_one_source_ancestry(self):
        r=m.check(manifest(),mock_fetch)
        self.assertEqual(len(r["declared_ancestry_roots"]),1)
        self.assertEqual(r["independently_authenticated_witnesses"],0)
    def test_reversed_sequence_rejected(self):
        r=m.check(list(reversed(manifest())),mock_fetch)
        self.assertIn("CHECKPOINT_COUNTER_REWIND_OR_REPLAY",r["blockers"])
    def test_same_checkpoint_replayed(self):
        t=manifest();t[1]["url"]=t[0]["url"]+"?duplicate=1"
        t[1]["expected_byte_sha256"]=t[0]["expected_byte_sha256"]
        r=m.check(t,mock_fetch)
        self.assertIn("CHECKPOINT_REPLAY",r["blockers"])
    def test_signature_change_rejected(self):
        fixtures_raw=fixtures()
        fixtures_raw[1]["payload"]["checkpoint_sequence"]=999
        def broken(url):
            idx=0 if "-0.json" in url else 1
            return {"status":200,"bytes":m.canonical(fixtures_raw[idx])}
        r=m.check(manifest(),broken)
        self.assertIn("CHECKPOINT_SIGNATURE_INVALID",r["blockers"])
    def test_wrong_key_pin(self):
        t=manifest();t[1]["public_key_sha256"]="f"*64
        self.assertIn("SIGNER_KEY_PIN_MISMATCH",m.check(t,mock_fetch)["blockers"])
    def test_byte_pin_changed(self):
        t=manifest();t[0]["expected_byte_sha256"]="0"*64
        self.assertIn("REMOTE_BYTE_PIN_MISMATCH",m.check(t,mock_fetch)["blockers"])
    def test_missing_remote(self):
        def broken(url): raise OSError("unavailable")
        self.assertIn("REMOTE_FETCH_FAILED_OSError",m.check(manifest(),broken)["blockers"])
    def test_private_url_rejected(self):
        t=manifest();t[0]["url"]="https://127.0.0.1/checkpoint"
        self.assertIn("IP_LITERAL_FORBIDDEN",m.check(t,mock_fetch)["blockers"])
    def test_empty_inventory_rejected(self):
        self.assertIn("SESSION_INVENTORY_INVALID",m.check([],mock_fetch)["blockers"])
    def test_three_claimed_sources_not_independent(self):
        t=manifest()
        t.append(dict(t[1],id="third",url=t[1]["url"]+"?other=1",ancestry_root="third-claimed"))
        t[0]["ancestry_root"]="first-claimed";t[1]["ancestry_root"]="second-claimed"
        r=m.check(t,mock_fetch)
        self.assertEqual(len(r["declared_ancestry_roots"]),3)
        self.assertEqual(r["independently_authenticated_witnesses"],0)
    def test_report_digest(self):
        r=m.check(manifest(),mock_fetch);h=r.pop("evidence_sha256")
        self.assertEqual(m.digest(r),h)
    def test_key_provisioning_remains_hold(self):
        r=m.check(manifest(),mock_fetch)
        self.assertIn("SOURCE_OWNED_KEY_PIN_NOT_INDEPENDENT",r["blockers"])
        self.assertFalse(r["lock_cleared"])
if __name__=="__main__":unittest.main()
