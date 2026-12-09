"""SAPPHON-642: inherited 252 plus 8 strict remote-byte readback cases."""
import copy
from test_signed_publication641 import Custody641Tests
from external_readback642 import Readback642
from dual_highwater614 import Hold,raw

class Custody642Tests(Custody641Tests):
    def ready642(self):
        self.ready641()
        receipt=self.publication.publish()["receipt"]
        self.readback_path=self.root/"readback-642.db"
        self.r642=Readback642(self.readback_path,self.publication)
        self.addCleanup(lambda:self.r642.close() if self.r642 is not None else None)
        return raw(receipt)

    def test_253_exact_remote_bytes_consumed(self):
        fetched=self.ready642()
        got=self.r642.consume(fetched)
        self.assertEqual(got["sequence"],1)
        self.assertFalse(got["external_source_verified"])

    def test_254_remote_bytes_required(self):
        self.ready642()
        with self.assertRaisesRegex(Hold,"remote publication bytes required"):
            self.r642.consume(None)

    def test_255_remote_mutation_denied(self):
        fetched=self.ready642()
        altered=bytearray(fetched)
        altered[-3]=ord("X")
        with self.assertRaises(Hold):self.r642.consume(bytes(altered))

    def test_256_remote_signature_substitution_denied(self):
        fetched=self.ready642()
        import json
        altered=json.loads(fetched);altered["signature"]="AA=="
        with self.assertRaisesRegex(Hold,"signature invalid"):
            self.r642.consume(raw(altered))

    def test_257_replayed_remote_bytes_denied_after_restart(self):
        fetched=self.ready642();self.r642.consume(fetched)
        self.r642.close();self.r642=None
        self.r642=Readback642(self.readback_path,self.publication)
        with self.assertRaisesRegex(Hold,"stale remote"):
            self.r642.consume(fetched)

    def test_258_missing_pair_refuses_remote_promotion(self):
        fetched=self.ready642()
        self.p640.db.execute("DELETE FROM paired")
        with self.assertRaises(Hold):self.r642.consume(fetched)
        self.assertEqual(self.r642.latest()[0],0)

    def test_259_tampered_observation_ledger_denied(self):
        fetched=self.ready642();self.r642.consume(fetched)
        self.r642.db.execute("UPDATE observed SET remote_bytes=?",(b"{}",))
        with self.assertRaises(Hold):self.r642.latest()

    def test_260_local_receipt_without_remote_cannot_qualify(self):
        fetched=self.ready642()
        self.assertEqual(self.r642.latest()[0],0)
        with self.assertRaisesRegex(Hold,"remote publication bytes required"):
            self.r642.consume(b"")
        self.assertEqual(self.r642.latest()[0],0)

def load_tests(loader,tests,pattern):
    return loader.loadTestsFromTestCase(Custody642Tests)

if __name__=="__main__":
    import unittest
    unittest.main(verbosity=2)
