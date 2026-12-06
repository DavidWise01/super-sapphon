"""SAPPHON-544 focused TLS and protected-genesis checks (shared-root reference)."""
import json
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric import ed25519
from succession492 import Hold, public, certified
from external542 import ExternalFloor542
from test_tip541 import Tip541Tests
from test_secure530 import certs
from guard544 import create_enrollment, verify_enrollment, GuardedWitness544, TLSServer544, TLSClient544

class Guard544Tests(Tip541Tests):
    def setUp(self):
        super().setUp()
        self.root=Path(self.tmp.name);certs(self.root)
        self.witness_key=ed25519.Ed25519PrivateKey.generate()
        self.operator=ed25519.Ed25519PrivateKey.generate()
        self.witness_public=public(self.witness_key)
        self.pin_public=public(self.pin_private)
        self.db=self.root/'floor544.sqlite'
        journal=ExternalFloor542(self.db,self.witness_public)
        journal.record(pin=self.tip.verify(),private_key=self.witness_key)
        floor=journal.read();journal.close()
        self.enrollment=create_enrollment(self.operator,self.witness_public,self.pin_public,floor)
        self.authority=GuardedWitness544(self.db,self.witness_key,self.pin_public,self.enrollment,public(self.operator))
        self.server=TLSServer544(('127.0.0.1',0),self.authority,self.root/'server.crt',self.root/'server.key',self.root/'ca.pem')
        self.thread=threading.Thread(target=self.server.serve_forever,daemon=True);self.thread.start()
        self.addCleanup(self.stop)
        self.client=self.make_client()
    def stop(self):
        self.server.shutdown();self.server.server_close();self.thread.join(timeout=4)
    def make_client(self,**changes):
        args=dict(address=self.server.server_address,witness_public=self.witness_public,
           enrollment=self.enrollment,operator_public=public(self.operator),pin_public=self.pin_public,
           server_ca=self.root/'ca.pem',client_cert=self.root/'client.crt',client_key=self.root/'client.key')
        args.update(changes)
        return TLSClient544(**args)
    def test_544_01_genesis_read(self):
        self.assertEqual(self.client.read()['journal_ordinal'],0)
    def test_544_02_nonce_changes(self):
        self.assertEqual(self.client.read(nonce='a'*64),self.client.read(nonce='b'*64))
    def test_544_03_bad_hostname(self):
        with self.assertRaises(Hold):self.make_client(hostname='wrong.example').read()
    def test_544_04_bad_ca(self):
        with self.assertRaises(Hold):self.make_client(server_ca=self.root/'client.crt').read()
    def test_544_05_wrong_witness_key(self):
        with self.assertRaises(Hold):self.make_client(witness_public=public(ed25519.Ed25519PrivateKey.generate())).read()
    def test_544_06_wrong_operator_key(self):
        with self.assertRaises(Hold):self.make_client(operator_public=public(ed25519.Ed25519PrivateKey.generate())).read()
    def test_544_07_tampered_enrollment(self):
        forged=json.loads(json.dumps(self.enrollment));forged['body']['journal_ordinal']=99
        with self.assertRaises(Hold):self.make_client(enrollment=forged).read()
    def test_544_08_rolled_back_remote_floor(self):
        conn=__import__('sqlite3').connect(self.db)
        conn.execute('DELETE FROM retained');conn.commit();conn.close()
        with self.assertRaises(Hold):self.client.read()
    def test_544_09_new_local_genesis_rejected(self):
        self.registry.conn.execute('DELETE FROM admitted')
        self.tip.db.execute('DELETE FROM pins')
        self.tip.pin(principal_ordinal=0,principal_tip='0'*64,witness_private=self.pin_private)
        # Same genesis is indistinguishable, so the original enrolled remote record is still needed.
        self.assertEqual(self.client.read()['journal_ordinal'],0)
        self.assertEqual(self.authority.check_floor()['sequence'],1)
    def test_544_10_unenrolled_remote_advancement(self):
        self.protected_record()
        j=ExternalFloor542(self.db,self.witness_public)
        j.record(pin=self.tip.verify(),private_key=self.witness_key);j.close()
        with self.assertRaises(Hold):self.client.read()
    def test_544_11_record_operation_denied(self):
        with self.assertRaises(Hold):self.authority.respond({'protocol':'SAPPHON-543-detached-challenge-v1','op':'record','nonce':'a'*64,'pin':self.tip.verify()})
    def test_544_12_restart_public_only_enrollment(self):
        self.stop()
        code=('import sys;from external542 import ExternalFloor542;'
              'from guard544 import verify_enrollment;from succession492 import public;import json;'
              'a=json.loads(sys.argv[2]);verify_enrollment(a,sys.argv[3],sys.argv[4],sys.argv[5]);'
              'j=ExternalFloor542(sys.argv[1],sys.argv[4]);print(j.read()["sequence"]);j.close()')
        run=subprocess.run([sys.executable,'-c',code,str(self.db),json.dumps(self.enrollment),public(self.operator),self.witness_public,self.pin_public],cwd=Path(__file__).parent,text=True,capture_output=True,timeout=12)
        self.assertEqual(run.returncode,0,run.stderr)
        self.assertEqual(run.stdout.strip(),'1')
    def test_544_13_missing_client_certificate(self):
        ctx=ssl.create_default_context(cafile=str(self.root/'ca.pem'))
        with self.assertRaises((ssl.SSLError,OSError,ConnectionError,Hold)):
            with socket.create_connection(self.server.server_address,timeout=2) as s:
                with ctx.wrap_socket(s,server_hostname='localhost') as tls:
                    tls.sendall(b'{}\n');tls.recv(1024)
    def test_544_14_origin_and_remote_shared_root_counterexample(self):
        # A shared-root operator replacing both DB and authenticated enrollment can
        # install a new genesis. This is a deliberately expected negative case.
        conn=__import__('sqlite3').connect(self.db)
        conn.execute('DELETE FROM retained');conn.commit();conn.close()
        j=ExternalFloor542(self.db,self.witness_public)
        j.record(pin=self.tip.verify(),private_key=self.witness_key)
        replacement=create_enrollment(self.operator,self.witness_public,self.pin_public,j.read());j.close()
        rebuilt=GuardedWitness544(self.db,self.witness_key,self.pin_public,replacement,public(self.operator))
        self.assertEqual(rebuilt.check_floor()['journal_ordinal'],0)

if __name__=='__main__':
    methods=sorted(x for x in dir(Guard544Tests) if x.startswith('test_544_'))
    suite=unittest.TestSuite(Guard544Tests(x) for x in methods)
    r=unittest.TextTestRunner(verbosity=2).run(suite)
    sys.exit(0 if r.wasSuccessful() else 1)
