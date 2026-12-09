"""Eight negative/positive checks for exact hosted bundle verification."""
import os
import copy
import unittest
from pathlib import Path
from test_signed_publication641 import Custody641Tests
from dual_highwater614 import Hold,H,raw,pub_bytes
from hosted_bundle643 import verify_bundle
import base64

class Hosted643Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.case=Custody641Tests("test_245_exact_signed_publication")
        cls.case.setUp()
        cls.case.ready641()
        result=cls.case.publication.publish()
        cls.digest=result["digest"]
        case=cls.case
        seq,_,_=case.p640.latest()
        import json
        pair=json.loads(case.p640.db.execute("SELECT record FROM paired WHERE seq=?",(seq,)).fetchone()[0])
        data={"publication.json":result["receipt"],"pair.json":pair,
              "witness_a.json":case.external.latest()[3],
              "witness_b.json":case.b640.latest()[3],
              "succession.json":case.s638.latest()[2]}
        key=lambda p:base64.b64encode(pub_bytes(p)).decode()
        manifest={"protocol":"SAPPHON-643-hosted-readback-v1",
            "identity":"retained-custody-635","repository":"DavidWise01/super-sapphon",
            "run_id":"12345","head_sha":"a"*40,
            "publisher_key":key(case.publication.public),
            "witness_a_key":key(case.external.public),
            "witness_b_key":key(case.b640.public),
            "succession_signer_key":key(case.s638.public),
            "succession_challenger_key":key(case.s638.challenger),
            "sha256":{n:H(raw(v)) for n,v in data.items()}}
        cls.data={n:raw(v) for n,v in data.items()}
        cls.data["manifest.json"]=raw(manifest)

    @classmethod
    def tearDownClass(cls):cls.case.doCleanups()

    def verify(self,data):
        return verify_bundle(data,self.digest,"12345","a"*40)

    def test_261_exact_bundle(self):
        self.assertEqual(self.verify(self.data)["status"],"HOSTED_BYTES_CRYPTOGRAPHICALLY_VALID")

    def test_262_missing_member(self):
        bad=dict(self.data);bad.pop("pair.json")
        with self.assertRaisesRegex(Hold,"missing exact"):
            self.verify(bad)

    def test_263_modified_publication(self):
        bad=dict(self.data);bad["publication.json"]=b"{}"
        with self.assertRaises(Hold):self.verify(bad)

    def test_264_wrong_run_identity(self):
        with self.assertRaisesRegex(Hold,"source identity"):
            verify_bundle(self.data,self.digest,"54321","a"*40)

    def test_265_wrong_commit_identity(self):
        with self.assertRaisesRegex(Hold,"source identity"):
            verify_bundle(self.data,self.digest,"12345","b"*40)

    def test_266_wrong_trusted_publication_tip(self):
        with self.assertRaisesRegex(Hold,"expected signed publication"):
            verify_bundle(self.data,"f"*64,"12345","a"*40)

    def test_267_witness_a_bytes_substitution(self):
        bad=dict(self.data);bad["witness_a.json"]=bad["witness_b.json"]
        with self.assertRaises(Hold):self.verify(bad)

    def test_268_mutated_manifest(self):
        import json
        bad=dict(self.data)
        manifest=json.loads(bad["manifest.json"])
        manifest["sha256"]["pair.json"]="0"*64
        bad["manifest.json"]=raw(manifest)
        with self.assertRaisesRegex(Hold,"digest mismatch"):
            self.verify(bad)

if __name__=="__main__":
    unittest.main(verbosity=2)
