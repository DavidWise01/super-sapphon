"""SAPPHON-612X: original source identity and atomic visibility regression.

Authentic frozen source bytes from 492 and 570 are used as test controls.
No synthetic 566 or 569 originals are claimed or installed.
"""
import hashlib
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from restore_bundle612x import (Hold,canonical,sha,install_bundle,
                                  verify_bundle,read_candidates,frozen_manifest)

class Bundle612XTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name)
        repo=Path(__file__).resolve().parents[2]
        self.sources={
            "succession492.py":repo/"sapphon/492/succession492.py",
            "atomic570.py":repo/"sapphon/570/atomic570.py"}
        self.identities={name:(sha(path.read_bytes()),"sapphon/"+(
            "492" if name=="succession492.py" else "570")+"/"+name)
            for name,path in self.sources.items()}
        self.manifest=self.root/"SHA256SUMS"
        self.manifest.write_text("".join(
            digest+"  "+name+"\n" for name,(digest,_) in self.identities.items()))
        self.output=self.root/"output"
        self.output.mkdir()

    def commit(self,**kw):
        return install_bundle(self.sources,self.output,self.identities,self.manifest,**kw)

    def audit(self):
        return verify_bundle(self.output/"originals612x",self.identities,self.manifest)

    def test_01_two_originals_commit_as_one_bundle(self):
        r=self.commit()
        self.assertEqual(r["status"],"EXACT_SOURCE_SET")
        self.assertEqual(set(x.name for x in (self.output/"originals612x").iterdir()),
                         {*self.sources,"receipt.json"})

    def test_02_restart_exact_readback(self):
        tip=self.commit()
        self.assertEqual(self.audit(),tip)

    def test_03_replay_rejected(self):
        self.commit()
        with self.assertRaisesRegex(Hold,"already committed"):self.commit()

    def test_04_missing_second_source_blocks_both(self):
        with self.assertRaisesRegex(Hold,"both original"):
            install_bundle({"succession492.py":self.sources["succession492.py"]},
                           self.output,self.identities,self.manifest)
        self.assertFalse((self.output/"originals612x").exists())

    def test_05_fake_source_blocks_both(self):
        fake=self.root/"fake";fake.write_bytes(b"counterfeit")
        with self.assertRaisesRegex(Hold,"substituted"):
            install_bundle({**self.sources,"atomic570.py":fake},self.output,
                           self.identities,self.manifest)
        self.assertFalse((self.output/"originals612x").exists())

    def test_06_different_frozen_manifest_denied(self):
        self.manifest.write_text("0"*64+"  succession492.py\n")
        with self.assertRaisesRegex(Hold,"absent"):
            self.commit()

    def test_07_symlink_original_candidate_denied(self):
        link=self.root/"candidate-link"
        link.symlink_to(self.sources["atomic570.py"])
        with self.assertRaisesRegex(Hold,"symlinked"):
            install_bundle({**self.sources,"atomic570.py":link},self.output,
                           self.identities,self.manifest)

    def test_08_before_rename_fault_leaves_no_admitted_bundle(self):
        def interrupt(stage):
            if stage=="before_rename":raise RuntimeError("injected")
        with self.assertRaisesRegex(RuntimeError,"injected"):
            self.commit(interrupt=interrupt)
        self.assertFalse((self.output/"originals612x").exists())
        self.assertFalse(any(p.name.startswith(".pending") for p in self.output.iterdir()))

    def test_09_after_rename_fault_retains_both_originals(self):
        def interrupt(stage):
            if stage=="after_rename":raise RuntimeError("injected")
        with self.assertRaisesRegex(RuntimeError,"injected"):
            self.commit(interrupt=interrupt)
        self.assertEqual(self.audit()["status"],"EXACT_SOURCE_SET")

    def test_10_altered_receipt_detected_on_reopen(self):
        self.commit()
        p=self.output/"originals612x/receipt.json"
        p.unlink()
        p.write_bytes(b'{"status":"forged"}')
        with self.assertRaisesRegex(Hold,"replaced"):
            self.audit()

    def test_11_altered_original_source_detected_on_reopen(self):
        self.commit()
        p=self.output/"originals612x/atomic570.py"
        p.unlink()
        p.write_bytes(b"modified")
        with self.assertRaisesRegex(Hold,"substituted"):
            self.audit()

    def test_12_truncated_bundle_denied(self):
        self.commit()
        (self.output/"originals612x/succession492.py").unlink()
        with self.assertRaisesRegex(Hold,"missing or extra"):
            self.audit()

    def test_13_extra_file_in_committed_bundle_denied(self):
        self.commit()
        (self.output/"originals612x/extra").write_text("fake")
        with self.assertRaisesRegex(Hold,"missing or extra"):
            self.audit()

    def test_14_existing_target_not_overwritten(self):
        target=self.output/"originals612x"
        target.mkdir()
        marker=target/"keep";marker.write_text("original")
        with self.assertRaisesRegex(Hold,"already committed"):
            self.commit()
        self.assertEqual(marker.read_text(),"original")

    def test_15_symlink_target_denied_without_follow(self):
        other=self.root/"other";other.mkdir()
        (self.output/"originals612x").symlink_to(other,target_is_directory=True)
        with self.assertRaisesRegex(Hold,"already committed"):
            self.commit()
        self.assertEqual(list(other.iterdir()),[])

    def test_16_symlink_receipt_rejected(self):
        self.commit()
        p=self.output/"originals612x/receipt.json"
        backup=self.root/"copy.json";backup.write_bytes(p.read_bytes())
        p.unlink();p.symlink_to(backup)
        with self.assertRaisesRegex(Hold,"receipt"):
            self.audit()

    def test_17_oversized_candidate_rejected(self):
        fake=self.root/"large";fake.write_bytes(b"a"*128)
        with patch("restore_bundle612x.MAX_BYTES",64):
            with self.assertRaisesRegex(Hold,"unbounded"):
                install_bundle({**self.sources,"atomic570.py":fake},self.output,
                               self.identities,self.manifest)

    def test_18_parent_directory_symlink_denied(self):
        proxy=self.root/"proxy";proxy.symlink_to(self.output,target_is_directory=True)
        with self.assertRaisesRegex(Hold,"not trusted"):
            install_bundle(self.sources,proxy,self.identities,self.manifest)

if __name__=="__main__":
    unittest.main(verbosity=2)
