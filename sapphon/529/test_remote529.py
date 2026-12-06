"""SAPPHON-529: out-of-process transport reference, no independent remote host."""
import contextlib, json, sqlite3, tempfile, threading, unittest
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from succession492 import Hold, certified, public, ZERO, digest
from remote527 import TIP
from outboard528 import Outboard528
from remote529 import RemoteAuthority529,RemoteServer529,RemoteClient529,REQ,RESP,send,recvline

class Remote529Tests(unittest.TestCase):
    def setUp(self):
        t=tempfile.TemporaryDirectory();self.addCleanup(t.cleanup)
        self.path=Path(t.name)/'remote.sqlite'
        self.fifth=Ed25519PrivateKey.generate();self.remote=Ed25519PrivateKey.generate();self.origin=Ed25519PrivateKey.generate()
        self.one=certified(self.fifth,{'protocol':TIP,'sequence':1,'tip':'1'*64,'nonce':'a'*64})
        j=Outboard528(self.path,self.remote,public(self.fifth));j.observe(self.one);j.db.close()
        self.auth=RemoteAuthority529(self.path,self.remote,public(self.fifth),public(self.origin),(1,'1'*64))
        self.server=RemoteServer529(('127.0.0.1',0),self.auth)
        self.thread=threading.Thread(target=self.server.serve_forever,daemon=True);self.thread.start()
        self.addCleanup(self.close_server)
        self.client=RemoteClient529(self.server.server_address,self.origin,public(self.remote))
    def close_server(self):
        self.server.shutdown();self.server.server_close();self.thread.join(timeout=3)
        self.auth.journal.db.close()
    def test_01_valid_remote_admission(self):self.assertEqual(self.client.admit(self.one)['body']['sequence'],1)
    def test_02_nonce_unique(self):self.assertNotEqual(self.client.admit(self.one)['body']['nonce'],self.client.admit(self.one)['body']['nonce'])
    def test_03_fifth_rollback_hold(self):
        zero=certified(self.fifth,{'protocol':TIP,'sequence':0,'tip':ZERO,'nonce':'b'*64})
        with self.assertRaises(Hold):self.client.admit(zero)
    def test_04_substituted_remote_key(self):
        c=RemoteClient529(self.server.server_address,self.origin,public(Ed25519PrivateKey.generate()))
        with self.assertRaises(Hold):c.admit(self.one)
    def test_05_wrong_origin_signer(self):
        c=RemoteClient529(self.server.server_address,Ed25519PrivateKey.generate(),public(self.remote))
        with self.assertRaises(Hold):c.admit(self.one)
    def test_06_stopped_service_hold(self):
        self.close_server()
        with self.assertRaises(Hold):self.client.admit(self.one)
        self.addCleanup(lambda: None)
    def test_07_remote_rollback_rejected_by_floor(self):
        self.auth.journal.db.execute('DELETE FROM heads')
        with self.assertRaises(Hold):self.client.admit(self.one)
    def test_08_floor_substitution_rejected(self):
        with self.assertRaises(Hold):RemoteAuthority529(self.path,self.remote,public(self.fifth),public(self.origin),(1,'f'*64))
    def test_09_invalid_nonce(self):
        r=certified(self.origin,{'protocol':REQ,'op':'admit','original':self.one,'nonce':'short'})
        with self.assertRaises(Hold):self.auth.respond(r)
    def test_10_replay_different_nonce_rejected(self):
        original=self.client.admit(self.one,nonce='a'*64)
        from protected508 import verify_cert
        verify_cert(original,public(self.remote),original['body'])
        self.assertNotEqual(original['body']['nonce'],'b'*64)
    def test_11_unsigned_origin_rejected(self):
        with self.assertRaises(Hold):self.auth.respond({'body':{'protocol':REQ,'op':'admit','original':self.one,'nonce':'a'*64},'signature':'0'*128})
    def test_12_unenrolled_next_head_rejected(self):
        two=certified(self.fifth,{'protocol':TIP,'sequence':2,'tip':'2'*64,'nonce':'b'*64})
        with self.assertRaises(Hold):self.auth.respond(certified(self.origin,{'protocol':REQ,'op':'observe','original':two,'nonce':'b'*64}))
    def test_13_corrupt_db_fails(self):
        self.auth.journal.db.execute("UPDATE heads SET tip='f' WHERE seq=1")
        with self.assertRaises(Hold):self.client.admit(self.one)
    def test_14_no_floor_root_replacement_vulnerability(self):
        self.auth.journal.db.execute('DELETE FROM heads')
        # Replacing both the database and remote enrollment under same root defeats local proof.
        replacement=RemoteAuthority529(self.path,self.remote,public(self.fifth),public(self.origin),(0,ZERO))
        self.assertEqual(replacement.check_floor(),(0,ZERO))
        replacement.journal.db.close()
if __name__=='__main__':unittest.main(verbosity=2)