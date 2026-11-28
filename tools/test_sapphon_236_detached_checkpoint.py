#!/usr/bin/env python3
"""SAPPHON-236 signed detached checkpoint, restart and rollback regressions."""
import base64,copy,hashlib,tempfile,unittest
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
import sapphon_235_local_highwater as journal
import sapphon_236_detached_checkpoint as m

def checkpoint(rows,seq=0,prior=None,secret=None):
    key=secret or Ed25519PrivateKey.generate()
    p={"schema":m.SCHEMA,"custodian_id":"synthetic-custodian",
       "checkpoint_sequence":seq,"ledger_rows":len(rows),
       "ledger_highwater_sha256":rows[-1]["row_sha256"] if rows else None,
       "previous_checkpoint_sha256":m.sha(prior) if prior else None,
       "retention_reference":"locally-signed-fixture"}
    pub=key.public_key().public_bytes(Encoding.PEM,PublicFormat.SubjectPublicKeyInfo).decode()
    signed={"payload":p,"public_key_pem":pub,
            "signature_base64":base64.b64encode(key.sign(m.canonical(p))).decode()}
    anchor={"public_key_sha256":hashlib.sha256(pub.encode()).hexdigest(),
            "custodian_id":p["custodian_id"]}
    return signed,anchor,key

class Tests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.file=Path(self.tmp.name)/"ledger.jsonl"
        journal.append(self.file,"1"*64,"alpha",0)
        self.one=journal.read_rows(self.file)
        journal.append(self.file,"2"*64,"alpha",1)
        self.two=journal.read_rows(self.file)
    def test_equal_signed_checkpoint(self):
        c,a,_=checkpoint(self.two)
        v=m.assess(self.two,c,a)
        self.assertEqual(v["relation"],"CHECKPOINT_BYTES_MATCH")
        self.assertFalse(v["recovery_authorized"])
    def test_whole_ledger_rollback(self):
        c,a,_=checkpoint(self.two)
        v=m.assess(self.one,c,a)
        self.assertEqual(v["relation"],"LOCAL_WHOLE_LEDGER_ROLLBACK_DETECTED")
        self.assertIn("LOCAL_LEDGER_BEHIND_DETACHED_HIGHWATER",v["blockers"])
    def test_whole_ledger_erasure(self):
        c,a,_=checkpoint(self.two)
        self.assertEqual(m.assess([],c,a)["relation"],"LOCAL_WHOLE_LEDGER_ROLLBACK_DETECTED")
    def test_divergent_valid_history(self):
        other=Path(self.tmp.name)/"other"
        journal.append(other,"1"*64,"alpha",0)
        journal.append(other,"3"*64,"alpha",1)
        c,a,_=checkpoint(self.two)
        v=m.assess(journal.read_rows(other),c,a)
        self.assertEqual(v["relation"],"DIVERGENT_HISTORY_DETECTED")
    def test_unanchored_local_extension(self):
        c,a,_=checkpoint(self.one)
        self.assertEqual(m.assess(self.two,c,a)["relation"],"LOCAL_EXTENSION_NOT_EXTERNALLY_ANCHORED")
    def test_mutated_checkpoint_signature(self):
        c,a,_=checkpoint(self.two)
        c["payload"]["ledger_rows"]=1
        self.assertIn("CHECKPOINT_SIGNATURE_INVALID",m.assess(self.two,c,a)["blockers"])
    def test_wrong_key_anchor(self):
        c,a,_=checkpoint(self.two)
        a["public_key_sha256"]="0"*64
        self.assertIn("CHECKPOINT_ANCHOR_MISMATCH",m.assess(self.two,c,a)["blockers"])
    def test_no_external_anchor(self):
        c,a,_=checkpoint(self.two)
        self.assertIn("EXTERNALLY_PROVISIONED_ANCHOR_MISSING",m.assess(self.two,c)["blockers"])
    def test_signed_checkpoint_not_independent(self):
        c,a,_=checkpoint(self.two)
        v=m.assess(self.two,c,a)
        self.assertEqual(v["independently_authenticated_witnesses"],0)
        self.assertIn("INDEPENDENT_CUSTODY_UNVERIFIED",v["blockers"])
    def test_prior_checkpoint_chain(self):
        first,a,k=checkpoint(self.one)
        second,a,k=checkpoint(self.two,1,first,k)
        v=m.assess(self.two,second,a,first)
        self.assertNotIn("CHECKPOINT_ANCESTRY_MISMATCH",v["blockers"])
    def test_prior_checkpoint_wrong_ancestry(self):
        first,a,k=checkpoint(self.one)
        second,a,k=checkpoint(self.two,1,None,k)
        self.assertIn("CHECKPOINT_ANCESTRY_MISMATCH",m.assess(self.two,second,a,first)["blockers"])
    def test_counter_rewind(self):
        first,a,k=checkpoint(self.one,0)
        second,a,k=checkpoint(self.two,0,first,k)
        self.assertIn("CHECKPOINT_COUNTER_REWIND",m.assess(self.two,second,a,first)["blockers"])
    def test_unanchored_sequence(self):
        c,a,_=checkpoint(self.two,9)
        self.assertIn("CHECKPOINT_PREFIX_UNANCHORED",m.assess(self.two,c,a)["blockers"])
    def test_corrupt_local_history(self):
        c,a,_=checkpoint(self.two)
        modified=copy.deepcopy(self.two)
        modified[0]["nonce"]="a"*64
        self.assertEqual(m.assess(modified,c,a)["relation"],"INVALID_LOCAL_HISTORY")
    def test_report_digest_deterministic(self):
        c,a,_=checkpoint(self.two)
        v=m.assess(self.two,c,a)
        h=v.pop("evidence_sha256")
        self.assertEqual(h,m.sha(v))
    def test_invalid_envelope(self):
        v=m.assess(self.two,{},None)
        self.assertIn("CHECKPOINT_ENVELOPE_INVALID",v["blockers"])
if __name__=="__main__":unittest.main()
