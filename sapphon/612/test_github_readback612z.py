"""SAPPHON-612Z: deterministic falsification tests for authenticated remote parity.

Mocked REST wire responses are only protocol tests. Hosted CI separately
exercises real GitHub REST endpoints at a pinned commit with GITHUB_TOKEN.
"""
import base64
import copy
import hashlib
import unittest
from pathlib import Path

import github_readback612z as z

COMMIT="a"*40
ROOT=Path(__file__).resolve().parents[2]

def wire(path,data):
    return {"path":path,"type":"file","sha":z.git_blob(data),
            "size":len(data),"encoding":"base64",
            "content":base64.b64encode(data).decode("ascii")}

class GitReadback612ZTests(unittest.TestCase):
    def setUp(self):
        self.records={}
        api=f"https://api.github.com/repos/{z.OWNER}/{z.REPO}"
        self.api=api
        self.records[f"{api}/commits/{COMMIT}"]={"sha":COMMIT}
        self.filebytes={}
        for path in [z.MANIFEST_PATH,*z.SOURCES]:
            raw=(ROOT/path).read_bytes()
            self.filebytes[path]=raw
            self.records[f"{api}/contents/{path}?ref={COMMIT}"]=wire(path,raw)
            if path in z.SOURCES:
                self.records[f"{api}/git/blobs/{z.git_blob(raw)}"]=wire(path,raw)

    def fetch(self,url,token):
        if token!="verified-test-token":raise z.Hold("test bearer mismatch")
        return copy.deepcopy(self.records[url])

    def run_check(self):
        return z.remote_readback(COMMIT,"verified-test-token",self.fetch)

    def mutate_content(self,path,fn):
        url=f"{self.api}/contents/{path}?ref={COMMIT}"
        self.records[url]=fn(copy.deepcopy(self.records[url]))

    def test_01_valid_independent_rest_content_and_blob_pass(self):
        r=self.run_check()
        self.assertEqual(r["status"],"AUTHENTICATED_SAME_REPO_BYTE_PARITY")
        self.assertEqual(set(r["sources"]),set(z.SOURCES))

    def test_02_mismatched_commit_identity_denied(self):
        self.records[f"{self.api}/commits/{COMMIT}"]["sha"]="b"*40
        with self.assertRaisesRegex(z.Hold,"commit identity"):self.run_check()

    def test_03_wrong_source_digest_denied(self):
        def swap(r):
            raw=b"substituted source"
            r.update(content=base64.b64encode(raw).decode(),size=len(raw),
                     sha=z.git_blob(raw))
            return r
        self.mutate_content("sapphon/492/succession492.py",swap)
        with self.assertRaisesRegex(z.Hold,"frozen historical"):self.run_check()

    def test_04_wrong_path_denied(self):
        self.mutate_content("sapphon/570/atomic570.py",
                            lambda r:{**r,"path":"sapphon/570/fake.py"})
        with self.assertRaisesRegex(z.Hold,"path substitution"):self.run_check()

    def test_05_wrong_blob_path_sha_denied(self):
        self.mutate_content("sapphon/570/atomic570.py",
                            lambda r:{**r,"sha":"f"*40})
        with self.assertRaisesRegex(z.Hold,"blob identity"):self.run_check()

    def test_06_wrong_blob_endpoint_sha_denied(self):
        path="sapphon/570/atomic570.py"
        u=f"{self.api}/git/blobs/{z.git_blob(self.filebytes[path])}"
        self.records[u]["sha"]="f"*40
        with self.assertRaisesRegex(z.Hold,"blob endpoint"):self.run_check()

    def test_07_wrong_blob_endpoint_bytes_denied(self):
        path="sapphon/570/atomic570.py"
        u=f"{self.api}/git/blobs/{z.git_blob(self.filebytes[path])}"
        raw=b"impostor"
        self.records[u]["size"]=len(raw)
        self.records[u]["content"]=base64.b64encode(raw).decode()
        with self.assertRaisesRegex(z.Hold,"blob API bytes differ"):self.run_check()

    def test_08_manifest_blob_sha_denied(self):
        self.mutate_content(z.MANIFEST_PATH,lambda r:{**r,"sha":"0"*40})
        with self.assertRaisesRegex(z.Hold,"manifest blob mismatch"):self.run_check()

    def test_09_manifest_missing_historical_entry_denied(self):
        def drop(r):
            raw=b"empty manifest\n"
            r.update(content=base64.b64encode(raw).decode(),size=len(raw),
                     sha=z.git_blob(raw))
            return r
        self.mutate_content(z.MANIFEST_PATH,drop)
        with self.assertRaisesRegex(z.Hold,"manifest missing"):self.run_check()

    def test_10_duplicate_manifest_anchor_denied(self):
        def dup(r):
            raw=self.filebytes[z.MANIFEST_PATH]+(
                z.SOURCES["sapphon/492/succession492.py"]
                +"  succession492.py\n").encode()
            r.update(content=base64.b64encode(raw).decode(),size=len(raw),
                     sha=z.git_blob(raw))
            return r
        self.mutate_content(z.MANIFEST_PATH,dup)
        with self.assertRaisesRegex(z.Hold,"manifest missing"):self.run_check()

    def test_11_missing_token_denied(self):
        with self.assertRaisesRegex(z.Hold,"token"):
            z.request_json("https://api.github.com","")

    def test_12_short_commit_denied(self):
        with self.assertRaisesRegex(z.Hold,"hex"):
            z.remote_readback("ab","verified-test-token",self.fetch)

    def test_13_noncanonical_base64_denied(self):
        self.mutate_content("sapphon/492/succession492.py",
                            lambda r:{**r,"content":r["content"]+"@!"})
        with self.assertRaisesRegex(z.Hold,"noncanonical"):self.run_check()

    def test_14_wrong_size_denied(self):
        self.mutate_content("sapphon/492/succession492.py",
                            lambda r:{**r,"size":r["size"]-1})
        with self.assertRaisesRegex(z.Hold,"size mismatch"):self.run_check()

    def test_15_not_file_denied(self):
        self.mutate_content("sapphon/492/succession492.py",
                            lambda r:{**r,"type":"dir"})
        with self.assertRaisesRegex(z.Hold,"blob identity"):self.run_check()

    def test_16_unexpected_encoded_size_denied(self):
        with self.assertRaisesRegex(z.Hold,"bound"):
            z.decode_content({"encoding":"base64","content":"A"*120},limit=32)

    def test_17_exact_blob_parity_matches_original_bytes(self):
        self.run_check()
        for path,raw in self.filebytes.items():
            self.assertEqual(hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\x00"+raw).hexdigest(),
                             z.git_blob(raw))

    def test_18_no_source_write(self):
        before={p:hashlib.sha256(raw).hexdigest() for p,raw in self.filebytes.items()}
        self.run_check()
        self.assertEqual(before,{p:hashlib.sha256((ROOT/p).read_bytes()).hexdigest() for p in before})

if __name__=="__main__":
    unittest.main(verbosity=2)
