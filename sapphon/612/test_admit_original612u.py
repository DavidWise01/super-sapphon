"""SAPPHON-612U admission gate tests: no original 566/569 fixtures synthesized.

Exercise fail-closed behavior against nonexistent/wrong candidate bytes,
and positive controls using the already authenticated SAPPHON-492 original.
"""
import contextlib
import io
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
import admit_original612u as admission

class Admission612UTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name)
        self.manifest=self.root/"sapphon/589/SHA256SUMS"
        self.manifest.parent.mkdir(parents=True,exist_ok=True)
        self.manifest.write_text(admission.MANIFEST.read_text("utf-8"))
        self.known=admission.ROOT/"sapphon/492/succession492.py"
        self.known_name="succession492.py"
        self.known_digest="b436dae96a594c83cd2ee528869434ed458b221dfbfb6db1a82066e4b1c6571f"
        self.patcher=patch.multiple(admission,ROOT=self.root,MANIFEST=self.manifest,
            EXPECTED={**admission.EXPECTED,self.known_name:(
                self.known_digest,"sapphon/492/succession492.py")})
        self.patcher.start()
        self.addCleanup(self.patcher.stop)

    def test_01_historical_manifest_matches_original_492(self):
        data,path,digest=admission.check_source(self.known_name,self.known)
        self.assertEqual(digest,self.known_digest)
        self.assertEqual(len(data),9587)

    def test_02_wrong_live566_candidate_rejected(self):
        p=self.root/"fake.py";p.write_bytes(b"not the original source")
        with self.assertRaisesRegex(ValueError,"SHA-256 mismatch"):
            admission.check_source("live566.py",p)

    def test_03_wrong_recovery569_candidate_rejected(self):
        p=self.root/"fake.py";p.write_bytes(b"imitation source")
        with self.assertRaisesRegex(ValueError,"SHA-256 mismatch"):
            admission.check_source("recovery569.py",p)

    def test_04_missing_candidate_rejected(self):
        with self.assertRaisesRegex(ValueError,"regular non-symlink"):
            admission.check_source("live566.py",self.root/"missing.py")

    def test_05_symlink_source_rejected(self):
        p=self.root/"pointer.py"
        p.symlink_to(self.known)
        with self.assertRaisesRegex(ValueError,"regular non-symlink"):
            admission.check_source(self.known_name,p)

    def test_06_manifest_substitution_denied(self):
        self.manifest.write_text("f"*64+"  succession492.py\n")
        with self.assertRaisesRegex(ValueError,"not anchored"):
            admission.check_source(self.known_name,self.known)

    def test_07_original_verified_install_exact_once(self):
        output=io.StringIO()
        with contextlib.redirect_stdout(output):
            rc=admission.main([self.known_name,str(self.known),"--install"])
        self.assertEqual(rc,0)
        dest=self.root/"sapphon/492/succession492.py"
        self.assertEqual(dest.read_bytes(),self.known.read_bytes())
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(admission.main([self.known_name,str(self.known),"--install"]),2)
        self.assertEqual(dest.read_bytes(),self.known.read_bytes())

    def test_08_nonexistent_manifest_denied(self):
        self.manifest.unlink()
        with self.assertRaisesRegex(ValueError,"missing frozen"):
            admission.check_source(self.known_name,self.known)

    def test_09_readonly_mode_does_not_install(self):
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(admission.main([self.known_name,str(self.known)]),0)
        self.assertFalse((self.root/"sapphon/492/succession492.py").exists())

    def test_10_unknown_source_identity_denied(self):
        with self.assertRaisesRegex(ValueError,"unrecognized"):
            admission.check_source("fake566.py",self.known)

if __name__=="__main__":unittest.main(verbosity=2)
