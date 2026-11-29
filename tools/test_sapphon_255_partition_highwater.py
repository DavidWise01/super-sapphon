#!/usr/bin/env python3
"""SAPPHON-255 synthetic custody partition and highwater-fork regression cases."""
import base64
import copy
import unittest
import sapphon_255_partition_highwater as m
from test_sapphon_253_total_snapshot_audit import fixture
from test_sapphon_252_nonce_escrow_rollback import manifest,fetch

def make_claims():
    snap,ledger,receipt,pin,nonce,key=fixture()
    first=copy.deepcopy(receipt)
    ident="source-owner-negative-control"
    return [{"custodian_id":ident,"claimed_ancestry_root":"DavidWise01/super-sapphon",
             "status":"AVAILABLE","receipt":first,"key_pin":pin,
             "advertised_sequence":first["payload"]["row_count"]}],nonce,key

def clone_available(base,key,identity,root=None):
    other=copy.deepcopy(base)
    other["custodian_id"]=identity
    other["claimed_ancestry_root"]=root or base["claimed_ancestry_root"]
    other["receipt"]["payload"]["claimed_custodian"]=identity
    other["receipt"]["signature_base64"]=base64.b64encode(
        key.sign(m.canon(other["receipt"]["payload"]))).decode()
    return other

def unavailable(identity,status):
    return {"custodian_id":identity,"claimed_ancestry_root":"DavidWise01/super-sapphon",
            "status":status,"receipt":None,"key_pin":None,"advertised_sequence":None}

class Tests(unittest.TestCase):
    def setUp(self):
        self.obs,self.nonce,self.key=make_claims()
        self.forks=manifest()
    def audit(self,fetcher=fetch):
        return m.assess(self.obs,self.nonce,self.forks,fetcher)
    def test_one_signed_claim_valid(self):
        self.assertEqual(len(self.audit()["valid_source_owned_signed_claims"]),1)
    def test_all_recovery_held(self):
        r=self.audit()
        self.assertFalse(r["recovery_authorized"])
        self.assertFalse(r["lock_cleared"])
        self.assertEqual(r["independently_authenticated_witnesses"],0)
    def test_complete_competing_forks_retained(self):
        r=self.audit()["complete_remote_fork_readback"]
        self.assertEqual(r["complete_branches_verified"],2)
        self.assertEqual(len(r["forks_retained"]),1)
    def test_partition_refusal(self):
        self.obs.append(unavailable("offline-claimed-custodian","PARTITIONED"))
        self.assertIn("CUSTODIAN_PARTITIONED",self.audit()["faults"])
    def test_delayed_refusal(self):
        self.obs.append(unavailable("slow-custodian","DELAYED"))
        self.assertIn("CUSTODIAN_DELAYED",self.audit()["faults"])
    def test_same_signer_ancestry_collapse(self):
        self.obs.append(clone_available(self.obs[0],self.key,"same-key-second-label"))
        faults=self.audit()["faults"]
        self.assertIn("ONE_SIGNER_MULTIPLE_CLAIMED_CUSTODIANS",faults)
        self.assertIn("ONE_ANCESTRY_MULTIPLE_CLAIMED_CUSTODIANS",faults)
    def test_same_epoch_signed_head_conflict(self):
        other=clone_available(self.obs[0],self.key,"conflicting-label")
        other["receipt"]["payload"]["ledger_sha256"]="f"*64
        other["receipt"]["signature_base64"]=base64.b64encode(
            self.key.sign(m.canon(other["receipt"]["payload"]))).decode()
        self.obs.append(other)
        self.assertIn("CONTRADICTORY_SIGNED_HIGHWATER",self.audit()["faults"])
    def test_stale_signed_sequence(self):
        other=clone_available(self.obs[0],self.key,"stale-label")
        other["receipt"]["payload"]["row_count"]=2
        other["advertised_sequence"]=2
        other["receipt"]["signature_base64"]=base64.b64encode(
            self.key.sign(m.canon(other["receipt"]["payload"]))).decode()
        self.obs.append(other)
        self.assertIn("SIGNED_HIGHWATER_STALE",self.audit()["faults"])
    def test_signed_epoch_stale(self):
        other=clone_available(self.obs[0],self.key,"old-epoch")
        other["receipt"]["payload"]["claimed_retention_epoch"]=0
        other["receipt"]["signature_base64"]=base64.b64encode(
            self.key.sign(m.canon(other["receipt"]["payload"]))).decode()
        self.obs.append(other)
        self.assertIn("SIGNED_ESCROW_EPOCH_STALE",self.audit()["faults"])
    def test_advertisement_stale(self):
        self.obs[0]["advertised_sequence"]=1
        self.assertIn("ADVERTISEMENT_DIFFERS_FROM_SIGNED_ROW_COUNT",self.audit()["faults"])
    def test_tampered_fork_digest_signed(self):
        self.obs[0]["receipt"]["payload"]["fork_byte_sha256"]["branch-alpha"]="f"*64
        self.obs[0]["receipt"]["signature_base64"]=base64.b64encode(
            self.key.sign(m.canon(self.obs[0]["receipt"]["payload"]))).decode()
        self.assertIn("SIGNED_FORK_BYTES_MISMATCH",self.audit()["faults"])
    def test_receipt_signature_invalid(self):
        self.obs[0]["receipt"]["signature_base64"]="invalid"
        self.assertIn("ESCROW_SIGNATURE_INVALID",self.audit()["faults"])
    def test_source_offline(self):
        def offline(url):raise OSError("partition")
        self.assertIn("TWO_COMPLETE_COMPETING_FORKS_REQUIRED",self.audit(offline)["faults"])
    def test_first_fork_missing(self):
        self.forks=self.forks[1:]
        self.assertIn("TWO_COMPLETE_COMPETING_FORKS_REQUIRED",self.audit()["faults"])
    def test_second_fork_missing(self):
        self.forks=self.forks[:1]
        self.assertIn("TWO_COMPLETE_COMPETING_FORKS_REQUIRED",self.audit()["faults"])
    def test_evidence_digest(self):
        r=self.audit();h=r.pop("evidence_sha256")
        self.assertEqual(h,m.sha(r))
if __name__=="__main__":unittest.main()
