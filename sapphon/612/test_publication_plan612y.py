"""SAPPHON-612Y deterministic publication plan tests with authentic 492/570 bytes.

Not a claim of actual SAPPHON-566/569 source restoration or Git publication.
"""
import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from restore_bundle612x import Hold,install_bundle
from publication_plan612y import create_plan,git_blob,verify_remote_readback

class Publication612YTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name)
        repo=Path(__file__).resolve().parents[2]
        self.sources={
            "succession492.py":repo/"sapphon/492/succession492.py",
            "atomic570.py":repo/"sapphon/570/atomic570.py"}
        self.ids={name:(hashlib.sha256(p.read_bytes()).hexdigest(),
                  "sapphon/"+("492" if name=="succession492.py" else "570")+"/"+name)
                  for name,p in self.sources.items()}
        self.manifest=self.root/"SHA256SUMS"
        self.manifest.write_text("".join(
            f"{digest}  {name}\n" for name,(digest,_) in self.ids.items()))
        self.parent=self.root/"intake"
        self.parent.mkdir()
        self.bundle=self.parent/"originals612x"

    def commit(self):
        install_bundle(self.sources,self.parent,self.ids,self.manifest)

    def plan(self):
        return create_plan(self.bundle,self.ids,self.manifest)

    def bytes_by_path(self):
        return {target:p.read_bytes()
                for name,p in self.sources.items()
                for target in [self.ids[name][1]]}

    def test_01_authentic_two_source_plan(self):
        self.commit()
        self.assertEqual(self.plan()["status"],"PLAN_VERIFIED_NO_PUBLICATION")

    def test_02_exact_git_blob_identity(self):
        self.commit()
        for entry in self.plan()["entries"]:
            raw=self.bytes_by_path()[entry["target_path"]]
            self.assertEqual(git_blob(raw),entry["git_blob_sha1"])

    def test_03_mock_authenticated_readback_equal_passes(self):
        self.commit()
        x=verify_remote_readback(self.plan(),self.bytes_by_path())
        self.assertEqual(x["status"],"EXACT_GIT_BLOB_BYTES")

    def test_04_wrong_bytes_denied(self):
        self.commit()
        objs=self.bytes_by_path()
        objs["sapphon/570/atomic570.py"]+=b" "
        with self.assertRaisesRegex(Hold,"remote blob differs"):
            verify_remote_readback(self.plan(),objs)

    def test_05_missing_published_file_denied(self):
        self.commit()
        objs=self.bytes_by_path()
        objs.pop("sapphon/570/atomic570.py")
        with self.assertRaisesRegex(Hold,"missing or substituted"):
            verify_remote_readback(self.plan(),objs)

    def test_06_extra_published_path_denied(self):
        self.commit()
        objs=self.bytes_by_path()
        objs["sapphon/fake.py"]=b""
        with self.assertRaisesRegex(Hold,"missing or substituted"):
            verify_remote_readback(self.plan(),objs)

    def test_07_nonbytes_remote_readback_denied(self):
        self.commit()
        objs=self.bytes_by_path()
        objs["sapphon/570/atomic570.py"]="not raw bytes"
        with self.assertRaisesRegex(Hold,"source bytes"):
            verify_remote_readback(self.plan(),objs)

    def test_08_incomplete_bundle_denied(self):
        with self.assertRaises(Hold):
            self.plan()

    def test_09_changed_bundle_source_denied(self):
        self.commit()
        p=self.bundle/"atomic570.py"
        p.unlink();p.write_bytes(b"substituted")
        with self.assertRaisesRegex(Hold,"substituted"):
            self.plan()

    def test_10_modified_receipt_denied(self):
        self.commit()
        p=self.bundle/"receipt.json"
        p.unlink();p.write_bytes(b"{}")
        with self.assertRaisesRegex(Hold,"receipt"):
            self.plan()

    def test_11_untrusted_plan_denied(self):
        self.commit()
        plan=self.plan()
        plan["status"]="fake-success"
        with self.assertRaisesRegex(Hold,"unverified publication plan"):
            verify_remote_readback(plan,self.bytes_by_path())

    def test_12_unsafe_absolute_target_denied(self):
        self.commit()
        altered={**self.ids}
        digest,_=altered["atomic570.py"]
        altered["atomic570.py"]=(digest,"/tmp/atomic570.py")
        with self.assertRaises(Hold):
            create_plan(self.bundle,altered,self.manifest)

    def test_13_empty_remote_git_object_set_denied(self):
        self.commit()
        with self.assertRaises(Hold):
            verify_remote_readback(self.plan(),{})

    def test_14_historical_source_bytes_remain_unchanged(self):
        before={name:p.read_bytes() for name,p in self.sources.items()}
        self.commit();self.plan()
        self.assertEqual(before,{name:p.read_bytes() for name,p in self.sources.items()})

if __name__=="__main__":
    unittest.main(verbosity=2)
