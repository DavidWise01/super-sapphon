"""SAPPHON-640: 236 inherited controls + eight dual-domain adversarial tests."""
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from test_external_highwater639 import Custody639Tests
from test_witness_succession638 import NONCE1
from external_highwater639 import Highwater639
from dual_highwater640 import DualHighwater640
from dual_highwater614 import Hold

class Custody640Tests(Custody639Tests):
    def ready640(self):
        w,sig=self.ready639()
        self.key_b=Ed25519PrivateKey.generate()
        self.path_b=self.root/"witness-B-640.db"
        self.b640=Highwater639(self.path_b,"retained-custody-635",self.key_b,self.s638)
        self.addCleanup(lambda:self.b640.close() if self.b640 is not None else None)
        self.pair_path=self.root/"pair-640.db"
        self.p640=DualHighwater640(self.pair_path,self.external,self.b640)
        self.addCleanup(lambda:self.p640.close() if self.p640 is not None else None)
        return w,sig

    def anchored640(self):
        w,sig=self.ready640()
        r=self.s638.consume(NONCE1,1,w["witness"],None,sig)["receipt"]
        a=self.external.anchor(r)
        b=self.b640.anchor(r)
        return r,a,b

    def test_237_two_distinct_signatures_agree(self):
        r,a,b=self.anchored640()
        self.assertNotEqual(a["digest"],b["digest"])
        proof=self.p640.pair()
        self.assertEqual(proof["sequence"],1)
        self.assertEqual(self.p640.observe()[0],1)

    def test_238_missing_second_witness_denied(self):
        w,sig=self.ready640()
        r=self.s638.consume(NONCE1,1,w["witness"],None,sig)["receipt"]
        self.external.anchor(r)
        with self.assertRaisesRegex(Hold,"fork"):
            self.p640.pair()

    def test_239_witness_a_rollback_denied(self):
        self.anchored640();self.p640.pair()
        self.external.db.execute("DELETE FROM highwater")
        with self.assertRaisesRegex(Hold,"fork"):
            self.p640.observe()

    def test_240_witness_b_rollback_denied(self):
        self.anchored640();self.p640.pair()
        self.b640.db.execute("DELETE FROM highwater")
        with self.assertRaisesRegex(Hold,"fork"):
            self.p640.observe()

    def test_241_pair_replay_denied(self):
        self.anchored640();self.p640.pair()
        with self.assertRaisesRegex(Hold,"replay"):
            self.p640.pair()

    def test_242_restart_retains_exact_dual_pair(self):
        self.anchored640();proof=self.p640.pair()
        self.p640.close();self.p640=None
        self.p640=DualHighwater640(self.pair_path,self.external,self.b640)
        self.assertEqual(self.p640.latest()[2],proof["pair_digest"])
        self.assertEqual(self.p640.observe()[0],1)

    def test_243_pair_row_tamper_denied(self):
        self.anchored640();self.p640.pair()
        self.p640.db.execute("UPDATE paired SET record=?",(b"{}",))
        with self.assertRaises(Hold):self.p640.observe()

    def test_244_key_substitution_refused(self):
        self.anchored640();self.p640.pair()
        self.b640.close();self.b640=None
        with self.assertRaisesRegex(Hold,"enrollment"):
            Highwater639(self.path_b,"retained-custody-635",
                         Ed25519PrivateKey.generate(),self.s638)
        self.b640=Highwater639(self.path_b,"retained-custody-635",self.key_b,self.s638)

def load_tests(loader,tests,pattern):
    return loader.loadTestsFromTestCase(Custody640Tests)

if __name__=="__main__":
    import unittest
    unittest.main(verbosity=2)
