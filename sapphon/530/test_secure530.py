"""SAPPHON-530 offline mTLS + signed independent-operator enrollment tests."""
import datetime as dt
import tempfile
import threading
import unittest
from pathlib import Path
from cryptography import x509
from cryptography.x509.oid import NameOID,ExtendedKeyUsageOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ed25519,rsa
from succession492 import Hold, certified, public, ZERO
from outboard528 import Outboard528
from remote527 import TIP
from secure530 import (signed_enrollment,verify_enrollment,EnrolledAuthority530,
                       MutualTLSServer530,MutualTLSClient530)


def certs(root):
    now=dt.datetime.now(dt.timezone.utc)
    ca_key=rsa.generate_private_key(public_exponent=65537,key_size=2048)
    ca_name=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,'SAPPHON530 TEST CA')])
    ca=(x509.CertificateBuilder().subject_name(ca_name).issuer_name(ca_name)
        .public_key(ca_key.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(now-dt.timedelta(days=1)).not_valid_after(now+dt.timedelta(days=2))
        .add_extension(x509.BasicConstraints(ca=True,path_length=0),critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()),critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()),critical=False)
        .add_extension(x509.KeyUsage(digital_signature=True,content_commitment=False,key_encipherment=False,data_encipherment=False,key_agreement=False,key_cert_sign=True,crl_sign=True,encipher_only=False,decipher_only=False),critical=True)
        .sign(ca_key,hashes.SHA256()))
    (root/'ca.pem').write_bytes(ca.public_bytes(serialization.Encoding.PEM))
    for name,eku in [('server',ExtendedKeyUsageOID.SERVER_AUTH),('client',ExtendedKeyUsageOID.CLIENT_AUTH)]:
        key=rsa.generate_private_key(public_exponent=65537,key_size=2048)
        subject=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,name)])
        b=(x509.CertificateBuilder().subject_name(subject).issuer_name(ca_name)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now-dt.timedelta(days=1)).not_valid_after(now+dt.timedelta(days=2))
            .add_extension(x509.BasicConstraints(ca=False,path_length=None),critical=True)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()),critical=False)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()),critical=False)
            .add_extension(x509.KeyUsage(digital_signature=True,content_commitment=False,key_encipherment=True,data_encipherment=False,key_agreement=False,key_cert_sign=False,crl_sign=False,encipher_only=False,decipher_only=False),critical=True)
            .add_extension(x509.ExtendedKeyUsage([eku]),critical=False))
        if name=='server': b=b.add_extension(x509.SubjectAlternativeName([x509.DNSName('localhost')]),critical=False)
        crt=b.sign(ca_key,hashes.SHA256())
        (root/f'{name}.crt').write_bytes(crt.public_bytes(serialization.Encoding.PEM))
        (root/f'{name}.key').write_bytes(key.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption()))

class Secure530Tests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory(); self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name);certs(self.root)
        self.fifth=ed25519.Ed25519PrivateKey.generate()
        self.remote=ed25519.Ed25519PrivateKey.generate()
        self.origin=ed25519.Ed25519PrivateKey.generate()
        self.operator=ed25519.Ed25519PrivateKey.generate()
        self.original=certified(self.fifth,{'protocol':TIP,'sequence':1,'tip':'1'*64,'nonce':'a'*64})
        self.db=self.root/'remote.sqlite'
        j=Outboard528(self.db,self.remote,public(self.fifth));j.observe(self.original);j.db.close()
        self.enroll=signed_enrollment(self.operator,public(self.remote),public(self.fifth),public(self.origin),1,'1'*64)
        self.auth=EnrolledAuthority530(self.db,self.remote,public(self.fifth),public(self.origin),self.enroll,public(self.operator))
        self.server=MutualTLSServer530(('127.0.0.1',0),self.auth,self.root/'server.crt',self.root/'server.key',self.root/'ca.pem')
        self.thread=threading.Thread(target=self.server.serve_forever,daemon=True);self.thread.start()
        self.addCleanup(self.stop)
        self.client=self.make_client()
    def stop(self):
        self.server.shutdown();self.server.server_close();self.thread.join(timeout=5);self.auth.journal.db.close()
    def make_client(self,**changes):
        args=dict(address=self.server.server_address,origin_key=self.origin,pinned_remote_public=public(self.remote),
                  server_ca=self.root/'ca.pem',client_certificate=self.root/'client.crt',
                  client_private_key=self.root/'client.key',hostname='localhost')
        args.update(changes)
        return MutualTLSClient530(**args)
    def test_01_mtls_live_admission(self):self.assertEqual(self.client.admit(self.original)['body']['sequence'],1)
    def test_02_nonce_different(self):self.assertNotEqual(self.client.admit(self.original)['body']['nonce'],self.client.admit(self.original)['body']['nonce'])
    def test_03_wrong_hostname(self):
        with self.assertRaises(Hold):self.make_client(hostname='wrong.example').admit(self.original)
    def test_04_wrong_certificate_ca(self):
        other=self.root/'wrongca.pem';other.write_bytes((self.root/'client.crt').read_bytes())
        with self.assertRaises(Hold):self.make_client(server_ca=other).admit(self.original)
    def test_05_client_cert_required(self):
        from secure530 import MutualTLSClient530
        import ssl,socket
        ctx=ssl.create_default_context(cafile=str(self.root/'ca.pem'))
        with self.assertRaises((ssl.SSLError,OSError,ConnectionError,Hold)):
            with socket.create_connection(self.server.server_address,timeout=2) as s:
                with ctx.wrap_socket(s,server_hostname='localhost') as tls:
                    from remote529 import send,recvline
                    send(tls,{'junk':True});recvline(tls)
    def test_06_wrong_origin_ed25519(self):
        with self.assertRaises(Hold):self.make_client(origin_key=ed25519.Ed25519PrivateKey.generate()).admit(self.original)
    def test_07_wrong_remote_ed25519(self):
        with self.assertRaises(Hold):self.make_client(pinned_remote_public=public(ed25519.Ed25519PrivateKey.generate())).admit(self.original)
    def test_08_wrong_operator_public(self):
        with self.assertRaises(Hold):EnrolledAuthority530(self.db,self.remote,public(self.fifth),public(self.origin),self.enroll,public(ed25519.Ed25519PrivateKey.generate()))
    def test_09_enrollment_binding_substitution(self):
        from copy import deepcopy
        bad=deepcopy(self.enroll);bad['body']['tip']='f'*64
        with self.assertRaises(Hold):EnrolledAuthority530(self.db,self.remote,public(self.fifth),public(self.origin),bad,public(self.operator))
    def test_10_rollback_below_external_floor(self):
        self.auth.journal.db.execute('DELETE FROM heads')
        with self.assertRaises(Hold):self.client.admit(self.original)
    def test_11_restart_and_signed_floor_readback(self):
        from secure530 import EnrolledAuthority530
        fresh=EnrolledAuthority530(self.db,self.remote,public(self.fifth),public(self.origin),self.enroll,public(self.operator))
        self.assertEqual(fresh.check_floor(),(1,'1'*64));fresh.journal.db.close()
    def test_12_unenrolled_advancement_hold(self):
        self.auth.journal.db.execute("UPDATE heads SET seq=2 WHERE seq=1")
        with self.assertRaises(Hold):self.client.admit(self.original)
    def test_13_explicit_reenrollment_requires_operator_key(self):
        nxt=signed_enrollment(self.operator,public(self.remote),public(self.fifth),public(self.origin),2,'2'*64)
        self.assertEqual(verify_enrollment(nxt,public(self.operator),public(self.remote),public(self.fifth),public(self.origin)),(2,'2'*64))
        with self.assertRaises(Hold):verify_enrollment(nxt,public(self.origin),public(self.remote),public(self.fifth),public(self.origin))
    def test_14_full_admin_rollback_failure_demonstration(self):
        self.auth.journal.db.execute('DELETE FROM heads')
        replacement=signed_enrollment(self.operator,public(self.remote),public(self.fifth),public(self.origin),0,ZERO)
        insecure=EnrolledAuthority530(self.db,self.remote,public(self.fifth),public(self.origin),replacement,public(self.operator))
        self.assertEqual(insecure.check_floor(),(0,ZERO))
        insecure.journal.db.close()
if __name__=='__main__':unittest.main(verbosity=2)
