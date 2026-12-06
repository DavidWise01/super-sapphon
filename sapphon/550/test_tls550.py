"""SAPPHON-550 local dual-signing + TLS credential rollout checks."""
import datetime as dt, tempfile, threading, unittest, sqlite3, json
from pathlib import Path
from cryptography import x509
from cryptography.x509.oid import NameOID, ExtendedKeyUsageOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, rsa
from succession492 import Hold, public, ZERO, digest
from live547 import RemoteEpochAuthority547, RemoteTLSServer547
from service548 import ServiceKey548, transition
from live549 import RotatingResponder549
from tls550 import TLSLedger550, PinnedTLSClient550, fingerprint, enrollment

def certificates(root):
    now=dt.datetime.now(dt.timezone.utc)
    ca_key=rsa.generate_private_key(public_exponent=65537,key_size=2048)
    ca_name=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,'SAPPHON550 Test CA')])
    ca=(x509.CertificateBuilder().subject_name(ca_name).issuer_name(ca_name).public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number()).not_valid_before(now-dt.timedelta(days=1))
        .not_valid_after(now+dt.timedelta(days=2))
        .add_extension(x509.BasicConstraints(ca=True,path_length=0),critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()),critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()),critical=False)
        .add_extension(x509.KeyUsage(digital_signature=True,content_commitment=False,key_encipherment=False,data_encipherment=False,key_agreement=False,key_cert_sign=True,crl_sign=True,encipher_only=False,decipher_only=False),critical=True)
        .sign(ca_key,hashes.SHA256()))
    (root/'ca.pem').write_bytes(ca.public_bytes(serialization.Encoding.PEM))
    for name,eku in [('server',ExtendedKeyUsageOID.SERVER_AUTH),('successor',ExtendedKeyUsageOID.SERVER_AUTH),('client',ExtendedKeyUsageOID.CLIENT_AUTH)]:
        key=rsa.generate_private_key(public_exponent=65537,key_size=2048)
        b=x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,name)])).issuer_name(ca_name).public_key(key.public_key()).serial_number(x509.random_serial_number()).not_valid_before(now-dt.timedelta(days=1)).not_valid_after(now+dt.timedelta(days=2))
        b=b.add_extension(x509.BasicConstraints(ca=False,path_length=None),critical=True).add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()),critical=False).add_extension(x509.ExtendedKeyUsage([eku]),critical=False)
        if name!='client':b=b.add_extension(x509.SubjectAlternativeName([x509.DNSName('localhost')]),critical=False)
        (root/f'{name}.crt').write_bytes(b.sign(ca_key,hashes.SHA256()).public_bytes(serialization.Encoding.PEM))
        (root/f'{name}.key').write_bytes(key.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption()))

class TLS550Tests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup);self.p=Path(self.temp.name)
        certificates(self.p)
        self.witness=ed25519.Ed25519PrivateKey.generate();self.operator=ed25519.Ed25519PrivateKey.generate()
        self.old=ed25519.Ed25519PrivateKey.generate();self.new=ed25519.Ed25519PrivateKey.generate()
        self.epoch=RemoteEpochAuthority547(self.p/'remote.sqlite',self.old,public(self.witness),public(self.operator))
        self.keys=ServiceKey548(self.p/'key.sqlite',self.p/'tip.sqlite',public(self.old),public(self.operator),self.epoch,self.old)
        self.responder=RotatingResponder549(self.epoch,self.keys)
        self.server=RemoteTLSServer547(('127.0.0.1',0),self.responder,self.p/'server.crt',self.p/'server.key',self.p/'ca.pem')
        self.server.client_ca_path=self.p/'ca.pem'
        self.thread=threading.Thread(target=self.server.serve_forever,daemon=True);self.thread.start()
        self.addCleanup(self.stop)
        self.ledger=TLSLedger550(self.p/'tls.sqlite',fingerprint(self.p/'server.crt'),public(self.old),public(self.operator),ZERO)
        self.client=self.client_new()
    def stop(self):
        self.server.shutdown();self.server.server_close();self.thread.join(timeout=5)
    def client_new(self):
        return PinnedTLSClient550(self.server.server_address,public(self.witness),public(self.operator),public(self.old),self.p/'ca.pem',self.p/'client.crt',self.p/'client.key',tls_fp=fingerprint(self.p/'server.crt'))
    def proof(self):return transition(self.old,self.new,self.operator,self.keys.audit(),'a'*64)
    def rotate(self):
        proof=self.proof();before=self.ledger.audit()
        adopted=enrollment(self.operator,before,fingerprint(self.p/'successor.crt'),proof,ZERO)
        self.responder.rotate_service_key(self.new,self.operator,'a'*64)
        self.ledger.rotate(self.p/'successor.crt',self.p/'successor.key',adopted,proof,self.server)
        return proof,adopted
    def test_01_genesis_read(self):self.assertEqual(self.client.read()['epoch'],0)
    def test_02_rotation_and_signed_adoption(self):
        proof,adopted=self.rotate()
        self.client.adopt_pair(proof,adopted,ZERO)
        self.assertEqual(self.client.read()['epoch'],0)
    def test_03_old_client_fails_after_both_rotations(self):
        self.rotate()
        with self.assertRaises(Hold):self.client.read()
    def test_04_ca_valid_unadopted_tls_rejected(self):
        # TLS replacement without rotation of signing key must not pass the pin.
        self.server.context.load_cert_chain(str(self.p/'successor.crt'),str(self.p/'successor.key'))
        with self.assertRaises(Hold):self.client.read()
    def test_05_operator_forgery_rejected(self):
        proof=self.proof();en=enrollment(self.operator,self.ledger.audit(),fingerprint(self.p/'successor.crt'),proof,ZERO)
        en['operator_signature']='0'*128
        with self.assertRaises(Hold):self.ledger.rotate(self.p/'successor.crt',self.p/'successor.key',en,proof,self.server)
        self.assertEqual(self.ledger.audit()['epoch'],0)
    def test_06_wrong_certificate_rejected(self):
        proof=self.proof();en=enrollment(self.operator,self.ledger.audit(),fingerprint(self.p/'successor.crt'),proof,ZERO)
        with self.assertRaises(Hold):self.ledger.rotate(self.p/'server.crt',self.p/'server.key',en,proof,self.server)
    def test_07_restart_exact_successor(self):
        proof,en=self.rotate()
        restarted=TLSLedger550(self.p/'tls.sqlite',fingerprint(self.p/'server.crt'),public(self.old),public(self.operator),ZERO)
        self.assertEqual(restarted.activate(self.p/'successor.crt',self.p/'successor.key',self.server)['epoch'],1)
        with self.assertRaises(Hold):restarted.activate(self.p/'server.crt',self.p/'server.key',self.server)
    def test_08_deleted_rotation_rejected_against_pinned_client(self):
        proof,en=self.rotate();self.client.adopt_pair(proof,en,ZERO)
        with sqlite3.connect(self.p/'tls.sqlite') as db:db.execute('DELETE FROM changes')
        self.assertEqual(self.ledger.audit()['epoch'],0)  # Explicit shared-admin vulnerability.
        with self.assertRaises(Hold):self.ledger.activate(self.p/'successor.crt',self.p/'successor.key',self.server)
    def test_09_changed_remote_tip_rejected(self):
        proof=self.proof();en=enrollment(self.operator,self.ledger.audit(),fingerprint(self.p/'successor.crt'),proof,ZERO)
        with self.assertRaises(Hold):self.client.adopt_pair(proof,en,'f'*64)
    def test_10_repeated_epoch_rejected(self):
        proof,en=self.rotate()
        with self.assertRaises(Hold):self.ledger.rotate(self.p/'successor.crt',self.p/'successor.key',en,proof,self.server)
    def test_11_tls_not_activated_until_after_commit(self):
        # When application signer changes first, old pinned clients must HOLD.
        proof=self.proof();self.responder.rotate_service_key(self.new,self.operator,'a'*64)
        with self.assertRaises(Hold):self.client.read()
    def test_12_truncated_tampered_ancestry(self):
        self.rotate()
        with sqlite3.connect(self.p/'tls.sqlite') as db:db.execute("UPDATE changes SET receipt='{}'")
        with self.assertRaises(Hold):self.ledger.audit()

if __name__=='__main__':unittest.main(verbosity=2)