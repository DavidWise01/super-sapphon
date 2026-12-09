"""SAPPHON-637 — 212 inherited cases plus 8 witness/rollback tests."""
import copy
import sqlite3
import shutil
from contextlib import closing
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from test_custody_ack636 import Custody636Tests
from retained_pin635 import PinnedCustody635
from witness_highwater637 import Witness637,verify_witness
from dual_highwater614 import Hold

class Custody637Tests(Custody636Tests):
    def ready637(self):
        self.ready636()
        self.witness_key=Ed25519PrivateKey.generate()
        self.witness_path=self.root/"witness-637.db"
        self.witness637=Witness637(self.witness_path,"retained-custody-635",
                                    self.witness_key,self.ack)
        self.addCleanup(lambda:self.witness637.close() if self.witness637 is not None else None)

    def first637(self):
        self.ready637()
        r=self.ask635()
        signed=self.ack.acknowledge(self.pin,r["receipt"],self.f632)
        return r,signed

    def test_213_signed_first_witness(self):
        r,a=self.first637()
        w=self.witness637.witness(a["pin"])
        self.assertEqual(w["sequence"],1)
        self.assertEqual(w["witness"]["body"]["ack_tip"],r["tip"])
        self.assertEqual(self.witness637.observe(),(1,r["tip"]))

    def test_214_replay_witness_refused(self):
        _,a=self.first637();self.witness637.witness(a["pin"])
        with self.assertRaisesRegex(Hold,"replay"):
            self.witness637.witness(a["pin"])

    def test_215_forged_authority_ack_refused(self):
        _,a=self.first637();bad=copy.deepcopy(a["pin"]);bad["signature"]="AA=="
        with self.assertRaisesRegex(Hold,"signature invalid"):
            self.witness637.witness(bad)

    def test_216_dual_local_journal_rollback_detected(self):
        _,a=self.first637();self.witness637.witness(a["pin"])
        self.service634.db.execute("DELETE FROM consumed")
        self.ack.db.execute("DELETE FROM acknowledged")
        with self.assertRaisesRegex(Hold,"authority rollback"):
            self.witness637.observe()

    def test_217_retained_witness_survives_process_restart(self):
        r,a=self.first637();self.witness637.witness(a["pin"])
        self.witness637.close();self.witness637=None
        self.witness637=Witness637(self.witness_path,"retained-custody-635",
                                    self.witness_key,self.ack)
        self.assertEqual(self.witness637.observe(),(1,r["tip"]))

    def test_218_unobserved_ack_denies_admission(self):
        self.first637()
        with self.assertRaisesRegex(Hold,"unobserved ack"):
            self.witness637.observe()

    def test_219_witness_bytes_tamper_denied(self):
        _,a=self.first637();self.witness637.witness(a["pin"])
        self.witness637.db.execute("UPDATE witnessed SET record=?",(b"{}",))
        with self.assertRaises(Hold):
            self.witness637.observe()

    def test_220_witness_key_substitution_denied(self):
        _,a=self.first637();self.witness637.witness(a["pin"])
        self.witness637.close();self.witness637=None
        with self.assertRaisesRegex(Hold,"enrollment"):
            Witness637(self.witness_path,"retained-custody-635",
                       Ed25519PrivateKey.generate(),self.ack)
        self.witness637=Witness637(self.witness_path,"retained-custody-635",
                                   self.witness_key,self.ack)

def load_tests(loader,tests,pattern):
    return loader.loadTestsFromTestCase(Custody637Tests)

if __name__=="__main__":
    import unittest
    unittest.main(verbosity=2)
