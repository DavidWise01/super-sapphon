"""SAPPHON-568 live mTLS interruption qualification."""
import multiprocessing, os, sqlite3, tempfile, unittest
from contextlib import closing
from pathlib import Path
from succession492 import Hold, digest
from test_live566 import Live566Tests
from live568 import LiveConsumption568

# Use fork in the Linux reference: the child inherits the live local TLS server
# address and credential files; it never gets an independent administrator.
def crash_after_remote(client, nonce, inventory):
    client.consume(nonce,inventory,after_remote=lambda:os._exit(68))
    os._exit(70)

class Live568Tests(Live566Tests):
    def setUp(self):
        super().setUp()
        self.consume_path=self.root/'client'/'consume.sqlite'
        self.zero=digest([])
    def consumer(self,**changes):
        opts=dict(address=self.server.server_address,origin_private=self.origin,
            enrollment_certificate=self.record,pin=self.pin,domain='custodian.alpha',
            ca=self.root/'ca.pem',cert=self.root/'client.crt',key=self.root/'client.key',
            deployment=self.deployment,deployment_pin=self.deployment_pin,
            expected_floor_tip=self.floor_tip,expected_inventory_digest=self.inventory,
            consumption_path=self.consume_path)
        opts.update(changes)
        return LiveConsumption568(**opts)
    def test_568_01_live_consumption(self):
        tip=self.consumer().consume(self.nonce(56801),self.zero)
        self.assertEqual(self.consumer().verify_consumed(tip)['count'],1)
    def test_568_02_replay_after_restart(self):
        n=self.nonce(56802);tip=self.consumer().consume(n,self.zero)
        self.stop();self.start()
        with self.assertRaises(Hold):self.consumer().consume(n,tip)
    def test_568_03_actual_client_process_exit(self):
        n=self.nonce(56803)
        # Spawn with fork context to preserve fixture access; real child os._exit().
        ctx=multiprocessing.get_context('fork')
        child=ctx.Process(target=crash_after_remote,args=(self.consumer(),n,self.zero))
        child.start();child.join(10)
        if child.is_alive():child.kill();child.join();self.fail('child did not exit')
        self.assertEqual(child.exitcode,68)
        pending=digest([(n,'RESERVED',None)])
        with self.assertRaises(Hold):self.consumer().verify_consumed(pending)
        with self.assertRaises(Hold):self.consumer().consume(n,pending)
        with self.assertRaises(Hold):self.client().read_floor(n)
    def test_568_04_pending_persists_service_restart(self):
        n=self.nonce(56804)
        with self.assertRaises(Hold):self.consumer().consume(n,self.zero,after_remote=lambda:(_ for _ in ()).throw(Hold('forced stop')))
        self.stop();self.start()
        pending=digest([(n,'RESERVED',None)])
        with self.assertRaises(Hold):self.consumer().verify_consumed(pending)
        with self.assertRaises(Hold):self.client().read_floor(n)
    def test_568_05_unavailable_remote_leaves_pending(self):
        n=self.nonce(56805);client=self.consumer();self.stop()
        with self.assertRaises(Hold):client.consume(n,self.zero)
        pending=digest([(n,'RESERVED',None)])
        with self.assertRaises(Hold):client.verify_consumed(pending)
    def test_568_06_stale_local_pin(self):
        tip=self.consumer().consume(self.nonce(56806),self.zero)
        with self.assertRaises(Hold):self.consumer().consume(self.nonce(56807),self.zero)
        self.assertEqual(self.consumer().verify_consumed(tip)['count'],1)
    def test_568_07_wrong_floor(self):
        with self.assertRaises(Hold):self.consumer(expected_floor_tip='f'*64).consume(self.nonce(56808),self.zero)
    def test_568_08_wrong_tls(self):
        bad=dict(self.consumer().deployment)
        with self.assertRaises(Hold):self.consumer(cert=self.root/'server.crt',key=self.root/'server.key').consume(self.nonce(56809),self.zero)
    def test_568_09_deleted_consumption_detected_by_surviving_tip(self):
        tip=self.consumer().consume(self.nonce(56810),self.zero)
        with closing(sqlite3.connect(self.consume_path)) as db:db.execute('DELETE FROM consumption');db.commit()
        with self.assertRaises(Hold):self.consumer().verify_consumed(tip)
    def test_568_10_changed_receipt_detected(self):
        tip=self.consumer().consume(self.nonce(56811),self.zero)
        with closing(sqlite3.connect(self.consume_path)) as db:
            db.execute("UPDATE consumption SET response_hash=?",('0'*64,));db.commit()
        with self.assertRaises(Hold):self.consumer().verify_consumed(tip)
    def test_568_11_malformed_nonce_fails_before_reservation(self):
        with self.assertRaises(Hold):self.consumer().consume('bad',self.zero)
        self.assertEqual(self.consumer().verify_consumed(self.zero)['count'],0)
    def test_568_12_bad_origin_private(self):
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        with self.assertRaises(Hold):self.consumer(origin_private=Ed25519PrivateKey.generate())
    def test_568_13_server_truncation(self):
        with closing(sqlite3.connect(self.floor.path)) as db:db.execute('DELETE FROM floors');db.commit()
        with self.assertRaises(Hold):self.consumer().consume(self.nonce(56813),self.zero)
    def test_568_14_joint_reset_counterexample(self):
        tip=self.consumer().consume(self.nonce(56814),self.zero)
        with closing(sqlite3.connect(self.consume_path)) as db:db.execute('DELETE FROM consumption');db.commit()
        # Losing every trusted local pin permits an empty reconstructed history.
        self.assertEqual(self.consumer().verify_consumed(self.zero)['count'],0)
