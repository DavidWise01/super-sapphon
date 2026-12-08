"""SAPPHON-612V: hostile archive screening without reconstructed 566/569."""
import hashlib
import io
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch
import archive_scan612v as scan

class Archive612VTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name)
        self.original=(scan.ROOT/"sapphon/492/succession492.py").read_bytes()
        self.fingerprint=hashlib.sha256(self.original).hexdigest()
        self.manifest=self.root/"SHA256SUMS"
        self.manifest.write_text(self.fingerprint+"  succession492.py\n")
        self.names=("succession492.py",)
        self.archive=self.root/"archive.zip"

    def make_zip(self, members, compression=zipfile.ZIP_DEFLATED):
        with zipfile.ZipFile(self.archive,"w",compression=compression) as z:
            for name,data in members:
                z.writestr(name,data)
        return self.archive

    def inspect(self):
        return scan.inspect_zip(self.archive,self.manifest,self.names)

    def test_01_exact_original_nested_member_passes(self):
        self.make_zip([("some/old/build/succession492.py",self.original)])
        r=self.inspect()
        self.assertEqual(r["status"],"EXACT_MATCH")
        self.assertEqual(r["matched_originals"][self.names[0]][0]["sha256"],self.fingerprint)

    def test_02_modified_source_refused(self):
        self.make_zip([("succession492.py",self.original+b" ")])
        self.assertEqual(self.inspect()["status"],"HOLD")

    def test_03_unrelated_file_does_not_qualify(self):
        self.make_zip([("README.txt",self.original)])
        self.assertEqual(self.inspect()["missing_originals"],["succession492.py"])

    def test_04_filename_without_matching_bytes_refused(self):
        self.make_zip([("succession492.py",b"import os\n")])
        self.assertEqual(self.inspect()["status"],"HOLD")

    def test_05_duplicate_member_path_denied(self):
        self.make_zip([("succession492.py",self.original),
                       ("succession492.py",self.original)])
        with self.assertRaisesRegex(scan.Hold,"duplicate"):
            self.inspect()

    def test_06_path_traversal_denied(self):
        self.make_zip([("../succession492.py",self.original)])
        with self.assertRaisesRegex(scan.Hold,"unsafe"):
            self.inspect()

    def test_07_absolute_path_denied(self):
        self.make_zip([("/succession492.py",self.original)])
        with self.assertRaisesRegex(scan.Hold,"unsafe"):
            self.inspect()

    def test_08_symlink_member_denied(self):
        link=zipfile.ZipInfo("succession492.py")
        link.create_system=3
        link.external_attr=(0o120777<<16)
        with zipfile.ZipFile(self.archive,"w") as z:z.writestr(link,"../victim")
        with self.assertRaisesRegex(scan.Hold,"symlink"):
            self.inspect()

    def test_09_oversize_member_denied(self):
        self.make_zip([("dummy.txt",b"z"*1024)])
        with patch.object(scan,"MAX_SINGLE",512):
            with self.assertRaisesRegex(scan.Hold,"oversized"):
                self.inspect()

    def test_10_total_archive_byte_ceiling_denied(self):
        self.make_zip([("x",b"x"*100),("y",b"x"*100)])
        with patch.object(scan,"MAX_TOTAL",120):
            with self.assertRaisesRegex(scan.Hold,"total"):
                self.inspect()

    def test_11_member_count_ceiling_denied(self):
        self.make_zip([("a","a"),("b","b")])
        with patch.object(scan,"MAX_MEMBERS",1):
            with self.assertRaisesRegex(scan.Hold,"member ceiling"):
                self.inspect()

    def test_12_conflicting_manifest_denied(self):
        self.manifest.write_text(self.fingerprint+"  succession492.py\n"+
                                 "a"*64+"  succession492.py\n")
        self.make_zip([("succession492.py",self.original)])
        with self.assertRaisesRegex(scan.Hold,"conflicting"):
            self.inspect()

    def test_13_missing_manifest_anchor_denied(self):
        self.manifest.write_text("")
        self.make_zip([("succession492.py",self.original)])
        with self.assertRaisesRegex(scan.Hold,"missing original manifest"):
            self.inspect()

    def test_14_corrupt_zip_denied(self):
        self.archive.write_bytes(b"not a zip")
        with self.assertRaisesRegex(scan.Hold,"unreadable"):
            self.inspect()

    def test_15_original_bytes_unmodified(self):
        self.make_zip([("succession492.py",self.original)])
        before=hashlib.sha256(self.original).hexdigest()
        self.inspect()
        after=hashlib.sha256((scan.ROOT/"sapphon/492/succession492.py").read_bytes()).hexdigest()
        self.assertEqual(before,after)

if __name__=="__main__":
    unittest.main(verbosity=2)
