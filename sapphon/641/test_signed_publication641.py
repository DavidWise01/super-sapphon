"""SAPPHON-641: 244 inherited tests and 8 signed publication tests."""
import copy
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from test_dual_highwater640 import Custody640Tests
from signed_publication641 import Publication641
from dual_highwater614 import Hold

class Custody641Tests(Custody640Tests):
    def ready641(self):
        self.anchored640()
        self.p640.pair()
        self.publisher_key=Ed25519PrivateKey.generate()
        self.pubpath=self.root/"publication-641.db"
        self.publication=Publication641(self.pubpath,"retained-custody-635",
                                         self.publisher_key,self.p640)
        self.addCleanup(lambda:self.publication.close() if self.publication is not None else None)

    def test_245_exact_signed_publication(self):
        self.ready641()
        result=self.publication.publish()
        self.assertEqual(result["sequence"],1)
        self.assertEqual(self.publication.latest()[2],result["digest"])

    def test_246_replay_publication_refused(self):
        self.ready641();self.publication.publish()
        with self.assertRaisesRegex(Hold,"stale publication"):
            self.publication.publish()

    def test_247_post_commit_interruption_retains_original(self):
        self.ready641()
        with self.assertRaisesRegex(Hold,"interruption"):
            self.publication.publish(interrupt_after_commit=True)
        saved=self.publication.latest()[3]
        self.assertEqual(self.publication.recover(saved)["receipt"],saved)

    def test_248_cross_session_exact_readback(self):
        self.ready641();receipt=self.publication.publish()["receipt"]
        self.publication.close();self.publication=None
        self.publication=Publication641(self.pubpath,"retained-custody-635",
                                         self.publisher_key,self.p640)
        self.assertEqual(self.publication.recover(receipt)["receipt"],receipt)

    def test_249_forged_recovery_receipt_denied(self):
        self.ready641();receipt=self.publication.publish()["receipt"]
        bad=copy.deepcopy(receipt);bad["signature"]="AA=="
        with self.assertRaises(Hold):self.publication.recover(bad)

    def test_250_pair_rollback_detected(self):
        self.ready641();receipt=self.publication.publish()["receipt"]
        self.p640.db.execute("DELETE FROM paired")
        with self.assertRaises(Hold):self.publication.recover(receipt)

    def test_251_mutated_published_bytes_denied(self):
        self.ready641();self.publication.publish()
        self.publication.db.execute("UPDATE published SET receipt=?",(b"{}",))
        with self.assertRaises(Hold):self.publication.latest()

    def test_252_publisher_key_substitution_denied(self):
        self.ready641();self.publication.publish()
        self.publication.close();self.publication=None
        with self.assertRaisesRegex(Hold,"enrollment"):
            Publication641(self.pubpath,"retained-custody-635",
                           Ed25519PrivateKey.generate(),self.p640)
        self.publication=Publication641(self.pubpath,"retained-custody-635",
                                         self.publisher_key,self.p640)

def load_tests(loader,tests,pattern):
    return loader.loadTestsFromTestCase(Custody641Tests)

if __name__=="__main__":
    import unittest
    unittest.main(verbosity=2)
