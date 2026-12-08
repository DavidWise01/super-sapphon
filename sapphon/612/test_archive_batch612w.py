"""SAPPHON-612W: split-archive original-source qualification tests.

Positive controls use actual historical 492 and 570 bytes, never generated
566/569 source. The production target names remain missing/HOLD.
"""
import hashlib
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch
from archive_batch612w import reconcile, Hold
import archive_batch612w as batch

class ArchiveBatch612WTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name)
        self.sources={
            "succession492.py":(batch.MANIFEST.parents[1]/"492/succession492.py").read_bytes(),
            "atomic570.py":(batch.MANIFEST.parents[1]/"570/atomic570.py").read_bytes()}
        self.manifest=self.root/"SHA256SUMS"
        self.manifest.write_text("".join(
            hashlib.sha256(data).hexdigest()+"  "+name+"\n"
            for name,data in self.sources.items()))
        self.names=tuple(self.sources)
        self.a=self.root/"a.zip";self.b=self.root/"b.zip"

    def zip(self,path,members):
        with zipfile.ZipFile(path,"w",zipfile.ZIP_DEFLATED) as z:
            for name,raw in members:z.writestr(name,raw)
        return path

    def run_batch(self,paths=None):
        return reconcile(paths if paths is not None else [self.a,self.b],
                         self.manifest,self.names)

    def split(self):
        self.zip(self.a,[("release/492/succession492.py",self.sources["succession492.py"])])
        self.zip(self.b,[("release/570/atomic570.py",self.sources["atomic570.py"])])

    def test_01_two_original_source_archives_qualify(self):
        self.split()
        r=self.run_batch()
        self.assertEqual(r["status"],"EXACT_SOURCE_SET")
        self.assertEqual(len(r["archive_evidence"]),2)
        self.assertEqual(set(r["original_matches"]),set(self.names))

    def test_02_missing_one_original_holds(self):
        self.split()
        self.assertEqual(self.run_batch([self.a])["missing"],["atomic570.py"])

    def test_03_counterfeit_source_fails_closed(self):
        self.split()
        self.zip(self.b,[("atomic570.py",b"counterfeit")])
        r=self.run_batch()
        self.assertEqual(r["status"],"HOLD")
        self.assertEqual(len(r["altered_candidates"]),1)

    def test_04_valid_and_counterfeit_source_conflict_holds(self):
        self.split()
        self.zip(self.b,[("atomic570.py",self.sources["atomic570.py"]),
                         ("other/succession492.py",b"substitution")])
        self.assertEqual(self.run_batch()["status"],"HOLD")

    def test_05_duplicate_authentic_source_across_archives_is_documented(self):
        self.split()
        self.zip(self.b,[("atomic570.py",self.sources["atomic570.py"]),
                         ("succession492.py",self.sources["succession492.py"])])
        self.assertEqual(len(self.run_batch()["original_matches"]["succession492.py"]),2)

    def test_06_corrupt_zip_refused(self):
        self.split()
        self.b.write_bytes(b"not a zip")
        with self.assertRaises(Hold):self.run_batch()

    def test_07_zip_path_traversal_refused(self):
        self.split()
        self.zip(self.b,[("../atomic570.py",self.sources["atomic570.py"])])
        with self.assertRaisesRegex(Hold,"unsafe"):self.run_batch()

    def test_08_symlink_archive_path_refused(self):
        self.split()
        link=self.root/"link.zip";link.symlink_to(self.a)
        with self.assertRaisesRegex(Hold,"symlink"):self.run_batch([link,self.b])

    def test_09_excessive_archive_count_refused(self):
        self.split()
        with patch.object(batch,"MAX_ARCHIVES",1):
            with self.assertRaisesRegex(Hold,"archive count"):self.run_batch()

    def test_10_archive_size_limit_refused(self):
        self.split()
        with patch.object(batch,"MAX_ARCHIVE_FILE",30):
            with self.assertRaisesRegex(Hold,"oversized archive"):self.run_batch()

    def test_11_no_archives_refused(self):
        with self.assertRaisesRegex(Hold,"archive count"):self.run_batch([])

    def test_12_sha256_provenance_bindings(self):
        self.split()
        r=self.run_batch()
        self.assertEqual(r["archive_evidence"][0]["archive_sha256"],
                         hashlib.sha256(self.a.read_bytes()).hexdigest())
        self.assertEqual(r["original_matches"]["atomic570.py"][0]["sha256"],
                         hashlib.sha256(self.sources["atomic570.py"]).hexdigest())

    def test_13_source_files_never_mutated(self):
        self.split()
        before={k:hashlib.sha256(v).hexdigest() for k,v in self.sources.items()}
        self.run_batch()
        after={k:hashlib.sha256((batch.MANIFEST.parents[1]/(
            "492/succession492.py" if k=="succession492.py" else "570/atomic570.py")).read_bytes()).hexdigest()
            for k in self.names}
        self.assertEqual(before,after)

if __name__=="__main__":
    unittest.main(verbosity=2)
