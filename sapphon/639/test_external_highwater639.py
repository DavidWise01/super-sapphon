"""SAPPHON-639: inherited 228 + 8 external-highwater qualification cases."""
import copy
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from test_witness_succession638 import Custody638Tests,NONCE1
from witness_succession638 import Succession638
from external_highwater639 import Highwater639,verify_highwater
from dual_highwater614 import Hold
from checkpoint619 import GENESIS

class Custody639Tests(Custody638Tests):
    def ready639(self):
        w,sig=self.first638()
        self.external_key=Ed25519PrivateKey.generate()
        self.external_path=self.root/"externally-retained-639.db"
        self.external=Highwater639(self.external_path,"retained-custody-635",
                                     self.external_key,self.s638)
        self.addCleanup(lambda:self.external.close() if self.external is not None else None)
        return w,sig

    def anchored639(self):
        w,sig=self.ready639()
        receipt=self.s638.consume(NONCE1,1,w["witness"],None,sig)["receipt"]
        proof=self.external.anchor(receipt)
        return receipt,proof

    def test_229_exact_external_signed_highwater(self):
        receipt,proof=self.anchored639()
        self.assertEqual(proof["sequence"],1)
        self.assertEqual(self.external.observe()[0],1)

    def test_230_replay_external_anchor_rejected(self):
        receipt,_=self.anchored639()
        with self.assertRaisesRegex(Hold,"replay"):
            self.external.anchor(receipt)

    def test_231_restored_succession_db_refused(self):
        self.anchored639()
        self.s638.db.execute("DELETE FROM consumed")
        with self.assertRaisesRegex(Hold,"rollback"):
            self.external.observe()

    def test_232_external_checkpoint_survives_restart(self):
        receipt,proof=self.anchored639()
        self.external.close();self.external=None
        self.external=Highwater639(self.external_path,"retained-custody-635",
                                    self.external_key,self.s638)
        self.assertEqual(self.external.latest()[2],proof["digest"])

    def test_233_substituted_external_key_denied(self):
        self.anchored639()
        self.external.close();self.external=None
        with self.assertRaisesRegex(Hold,"enrollment"):
            Highwater639(self.external_path,"retained-custody-635",
                          Ed25519PrivateKey.generate(),self.s638)
        self.external=Highwater639(self.external_path,"retained-custody-635",
                                    self.external_key,self.s638)

    def test_234_external_record_mutation_denied(self):
        self.anchored639()
        self.external.db.execute("UPDATE highwater SET record=?",(b"{}",))
        with self.assertRaises(Hold):self.external.latest()

    def test_235_absent_local_commit_cannot_anchor(self):
        w,sig=self.ready639()
        forged={"body":{},"signature":"AA=="}
        with self.assertRaises(Hold):self.external.anchor(forged)
        self.assertEqual(self.external.latest()[0],0)

    def test_236_distinct_keys_and_finality_hold(self):
        _,proof=self.anchored639()
        self.assertEqual(proof["independent_custody"],"HOLD")
        self.assertEqual(self.external.latest()[0],1)

def load_tests(loader,tests,pattern):
    return loader.loadTestsFromTestCase(Custody639Tests)

if __name__=="__main__":
    import unittest
    unittest.main(verbosity=2)
