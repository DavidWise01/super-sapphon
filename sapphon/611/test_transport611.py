"""SAPPHON-611 local mTLS transport and pinned signed readback tests.

These use real local TLS server/client certificates, Ed25519 signatures and
a localhost fixture response. They do not prove independent remote custody.
"""
import hashlib
import json
import ssl
import tempfile
import threading
import unittest
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, rsa
from cryptography.x509.oid import NameOID, ExtendedKeyUsageOID

from transport611 import Enrollment,Hold,canon,sha,readback_https611,verify_signed_readback611

def signed(key,body):
    return {"body":body,"signature":key.sign(canon(body)).hex()}

def pk(key):
    return key.public_key().public_bytes(
        serialization.Encoding.Raw,serialization.PublicFormat.Raw).hex()

def make_tls_certs(root):
    now=datetime.now(timezone.utc)
    ca=rsa.generate_private_key(public_exponent=65537,key_size=2048)
    ca_name=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,"SAPPHON611-TEST-CA")])
    ca_cert=(x509.CertificateBuilder().subject_name(ca_name).issuer_name(ca_name)
        .public_key(ca.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(now-timedelta(days=1)).not_valid_after(now+timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=True,path_length=None),critical=True)
        .add_extension(x509.KeyUsage(digital_signature=True,content_commitment=False,
            key_encipherment=False,data_encipherment=False,key_agreement=False,
            key_cert_sign=True,crl_sign=True,encipher_only=False,decipher_only=False),critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(ca.public_key()),critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca.public_key()),critical=False)
        .sign(ca,hashes.SHA256()))
    def identity(name,client=False):
        key=rsa.generate_private_key(public_exponent=65537,key_size=2048)
        cert=(x509.CertificateBuilder().subject_name(
            x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,name)]))
            .issuer_name(ca_name).public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now-timedelta(days=1))
            .not_valid_after(now+timedelta(days=1))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost")]),critical=False)
            .add_extension(x509.ExtendedKeyUsage([
                ExtendedKeyUsageOID.CLIENT_AUTH if client else ExtendedKeyUsageOID.SERVER_AUTH]),critical=False)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()),critical=False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca.public_key()),critical=False)
            .sign(ca,hashes.SHA256()))
        cp=root/(name+".crt")
        kp=root/(name+".key")
        cp.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        kp.write_bytes(key.private_bytes(serialization.Encoding.PEM,
            serialization.PrivateFormat.TraditionalOpenSSL,serialization.NoEncryption()))
        return cert,cp,kp
    (root/"ca.crt").write_bytes(ca_cert.public_bytes(serialization.Encoding.PEM))
    return identity("server"),identity("client",True)

class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        if self.path!="/v1/checkpoint-readback":
            self.send_error(404)
            return
        try:
            raw=self.rfile.read(int(self.headers["Content-Length"]))
            json.loads(raw)
            response=(self.server.force_response if self.server.force_response is not None
                      else self.server.response)
            body=canon(response)
            self.send_response(200)
            self.send_header("Content-Type","application/json")
            self.send_header("Content-Length",str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        except (ValueError,KeyError):
            self.send_error(400)
    def log_message(self,*args):
        pass

class Transport611Tests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name)
        server,client=make_tls_certs(self.root)
        self.acquirer=ed25519.Ed25519PrivateKey.generate()
        self.custodian=ed25519.Ed25519PrivateKey.generate()
        self.verifier=ed25519.Ed25519PrivateKey.generate()
        self.witness=ed25519.Ed25519PrivateKey.generate()
        self.enrollment="1"*64
        self.original="2"*64
        self.checkpoint=signed(self.custodian,dict(
            protocol="SAPPHON-609-signed-retained-acquisition-highwater-v1",
            previous_custody_tip="0"*64,
            original_acquisition_tip=self.original,
            custodian_public=pk(self.custodian),
            enrollment_digest=self.enrollment))
        self.query=signed(self.verifier,dict(
            protocol="SAPPHON-610-external-checkpoint-challenge-v1",
            operation="checkpoint_readback",nonce="3"*64,
            expected_witness_tip="0"*64,
            expected_custody_predecessor="0"*64,
            expected_original_acquisition_tip=self.original,
            checkpoint_sha256=sha(self.checkpoint),
            enrollment_digest=self.enrollment))
        self.response=dict(response=signed(self.witness,dict(
            protocol="SAPPHON-610-external-checkpoint-challenge-v1",
            operation="checkpoint_readback_result",ordinal=1,
            nonce=self.query["body"]["nonce"],query_hash=sha(self.query),
            previous_witness_tip="0"*64,prior_custody_tip="0"*64,
            custody_tip=sha(self.checkpoint),
            original_acquisition_tip=self.original,
            exact_checkpoint_sha256=hashlib.sha256(canon(self.checkpoint)).hexdigest(),
            enrollment_digest=self.enrollment,witness_public=pk(self.witness))),
            checkpoint=self.checkpoint)
        self.response["witness_tip"]=sha(self.response["response"])
        self.server=ThreadingHTTPServer(("127.0.0.1",0),Handler)
        self.server.response=self.response
        self.server.force_response=None
        ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(str(server[1]),str(server[2]))
        ctx.load_verify_locations(str(self.root/"ca.crt"))
        ctx.verify_mode=ssl.CERT_REQUIRED
        self.server.socket=ctx.wrap_socket(self.server.socket,server_side=True)
        thread=threading.Thread(target=self.server.serve_forever,daemon=True)
        thread.start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.enrolled=Enrollment(
            endpoint=f"https://localhost:{self.server.server_port}/v1/checkpoint-readback",
            tls_cert_sha256=hashlib.sha256(
                server[0].public_bytes(serialization.Encoding.DER)).hexdigest(),
            ca_path=str(self.root/"ca.crt"),client_cert_path=str(client[1]),
            client_key_path=str(client[2]),witness_public=pk(self.witness),
            verifier_public=pk(self.verifier),custody_public=pk(self.custodian),
            acquisition_public=pk(self.acquirer),
            enrollment_digest=self.enrollment,
            previous_witness_tip="0"*64,previous_custody_tip="0"*64,
            original_tip=self.original,
            expected_checkpoint_digest=sha(self.checkpoint),expected_ordinal=1)

    def test_01_localhost_mutual_tls_and_signed_readback(self):
        result,tip=readback_https611(self.query,self.enrolled)
        self.assertEqual(tip,self.response["witness_tip"])
    def test_02_server_certificate_pin_fails_closed(self):
        with self.assertRaises(Hold):
            readback_https611(self.query,replace(self.enrolled,tls_cert_sha256="f"*64))
    def test_03_signed_response_substitution(self):
        bad=json.loads(json.dumps(self.response))
        bad["response"]["signature"]="0"*128
        self.server.force_response=bad
        with self.assertRaises(Hold):readback_https611(self.query,self.enrolled)
    def test_04_wrong_original_tip(self):
        with self.assertRaises(Hold):
            verify_signed_readback611(self.query,self.response,
                replace(self.enrolled,original_tip="f"*64))
    def test_05_stale_witness_tip(self):
        with self.assertRaises(Hold):
            verify_signed_readback611(self.query,self.response,
                replace(self.enrolled,previous_witness_tip="f"*64))
    def test_06_different_enrolled_witness_key(self):
        key=ed25519.Ed25519PrivateKey.generate()
        with self.assertRaises(Hold):
            verify_signed_readback611(self.query,self.response,
                replace(self.enrolled,witness_public=pk(key)))
    def test_07_oversized_response(self):
        self.server.force_response=dict(self.response,padding="x"*5000)
        with self.assertRaises(Hold):
            readback_https611(self.query,replace(self.enrolled,max_reply=1024))
    def test_08_non_tls_endpoint(self):
        with self.assertRaises(Hold):
            readback_https611(self.query,replace(self.enrolled,
                endpoint="http://localhost:1234/v1/checkpoint-readback"))
    def test_09_wrong_endpoint_path(self):
        with self.assertRaises(Hold):
            readback_https611(self.query,replace(self.enrolled,
                endpoint="https://localhost:1234/admin"))
    def test_10_different_certificate_authority(self):
        with self.assertRaises(Hold):
            readback_https611(self.query,replace(self.enrolled,
                ca_path=str(self.root/"client.crt")))
    def test_11_missing_client_credentials(self):
        with self.assertRaises(Hold):
            readback_https611(self.query,replace(self.enrolled,
                client_cert_path=str(self.root/"missing.crt")))
    def test_12_custody_checkpoint_replacement(self):
        bad=json.loads(json.dumps(self.response))
        bad["checkpoint"]["body"]["original_acquisition_tip"]="f"*64
        self.server.force_response=bad
        with self.assertRaises(Hold):readback_https611(self.query,self.enrolled)
    def test_13_wrong_expected_ordinal(self):
        with self.assertRaises(Hold):
            verify_signed_readback611(self.query,self.response,
                replace(self.enrolled,expected_ordinal=2))
    def test_14_duplicate_signer_enrollment(self):
        with self.assertRaises(Hold):
            replace(self.enrolled,witness_public=pk(self.custodian)).validate()

if __name__=="__main__":
    unittest.main(verbosity=2)
