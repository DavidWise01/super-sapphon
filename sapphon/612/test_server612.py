"""SAPPHON-612: real localhost mTLS adapter around a SAPPHON-610 journal.

Integration imports the existing 610 signed fixture. The remote operator
and external historical tip authority are not mocked as independently held.
"""
import hashlib
import sqlite3
import ssl
import threading
import unittest
from dataclasses import replace
from pathlib import Path
from cryptography.hazmat.primitives import serialization
from succession492 import ZERO, digest, public, Hold
from test_witness610 import Witness610Tests
from test_transport611 import make_tls_certs
from transport611 import Enrollment,readback_https611
from server612 import WitnessServer612

class Server612Tests(Witness610Tests):
    def setUp(self):
        super().setUp()
        self.root=Path(self.tmp.name)
        server,client=make_tls_certs(self.root)
        client_pin=hashlib.sha256(
            client[0].public_bytes(serialization.Encoding.DER)).hexdigest()
        self.server=WitnessServer612(
            ("127.0.0.1",0),self.service,lambda:self.c1,
            client_pin,server[1],server[2],self.root/"ca.crt")
        self.thread=threading.Thread(target=self.server.serve_forever,daemon=True)
        self.thread.start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.enrolled=Enrollment(
            endpoint=f"https://localhost:{self.server.server_port}/v1/checkpoint-readback",
            tls_cert_sha256=hashlib.sha256(
                server[0].public_bytes(serialization.Encoding.DER)).hexdigest(),
            ca_path=str(self.root/"ca.crt"),
            client_cert_path=str(client[1]),client_key_path=str(client[2]),
            witness_public=public(self.witness),
            verifier_public=public(self.verifier),
            custody_public=public(self.custodian),
            acquisition_public=public(self.acquisition),
            enrollment_digest=self.enrollment,previous_witness_tip=ZERO,
            previous_custody_tip=ZERO,original_tip=self.original,
            expected_checkpoint_digest=digest(self.c1),
            expected_ordinal=1)

    def test_612_01_actual_journal_admission_over_mutual_tls(self):
        response,tip=readback_https611(self.q1,self.enrolled)
        self.assertEqual(self.service.audit()["count"],1)
        self.assertEqual(tip,self.service.expected_tip)
        self.assertEqual(response["checkpoint"],self.c1)

    def test_612_02_original_nonce_consumed_once_over_network(self):
        readback_https611(self.q1,self.enrolled)
        with self.assertRaises(Exception):
            readback_https611(self.q1,self.enrolled)
        self.assertEqual(self.service.audit()["count"],1)

    def test_612_03_restart_original_history(self):
        _,tip=readback_https611(self.q1,self.enrolled)
        from witness610 import CheckpointWitness610
        restarted=CheckpointWitness610(self.path,self.witness,public(self.custodian),
            public(self.acquisition),public(self.verifier),
            self.enrollment,tip,batch_size=1)
        self.assertEqual(restarted.audit()["count"],1)

    def test_612_04_wrong_transport_cert_pin(self):
        with self.assertRaises(Exception):
            readback_https611(self.q1,replace(self.enrolled,tls_cert_sha256="f"*64))
        self.assertEqual(self.service.audit()["count"],0)

    def test_612_05_stale_external_tip_blocks_admission(self):
        with self.assertRaises(Exception):
            readback_https611(self.q1,replace(self.enrolled,previous_witness_tip="f"*64))
        self.assertEqual(self.service.audit()["count"],0)

    def test_612_06_original_source_checkpoint_substitution_blocks(self):
        self.server.checkpoint_provider=lambda:{"body":{},"signature":"0"*128}
        with self.assertRaises(Exception):readback_https611(self.q1,self.enrolled)
        self.assertEqual(self.service.audit()["count"],0)

    def test_612_07_mismatched_client_cert_pin(self):
        self.server.pinned_client_cert_sha256="f"*64
        with self.assertRaises(Exception):readback_https611(self.q1,self.enrolled)
        self.assertEqual(self.service.audit()["count"],0)

if __name__=="__main__":
    cases=sorted(n for n in vars(Server612Tests) if n.startswith("test_612_"))
    result=unittest.TextTestRunner(verbosity=2).run(
        unittest.TestSuite(Server612Tests(n) for n in cases))
    raise SystemExit(0 if result.wasSuccessful() else 1)
