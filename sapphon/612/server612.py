"""SAPPHON-612: mTLS server adapter to the original SAPPHON-610 witness.

Never takes signing authority, a new witness tip, or an enrollment key from
the untrusted POST body. The instance must be initialized with separately
provided immutable enrollment and a pre-opened CheckpointWitness610.
The 610 journal transaction performs the one-use challenge admission.
"""
import hashlib
import json
import ssl
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from transport611 import Hold, canon, hex64, sha, verify, PATH

MAX_REQUEST=65536
MAX_RESPONSE=262144

class WitnessServer612(ThreadingHTTPServer):
    daemon_threads=True
    allow_reuse_address=True

    def __init__(self, address, journal, checkpoint_provider,
                 pinned_client_cert_sha256, certificate, private_key, client_ca):
        if (not hex64(pinned_client_cert_sha256)
            or not callable(checkpoint_provider)
            or not isinstance(journal.expected_tip,str)):
            raise Hold("witness server missing enrolled client or journal")
        self.journal=journal
        self.checkpoint_provider=checkpoint_provider
        self.pinned_client_cert_sha256=pinned_client_cert_sha256
        super().__init__(address,WitnessHandler612)
        context=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version=ssl.TLSVersion.TLSv1_2
        context.verify_mode=ssl.CERT_REQUIRED
        context.load_verify_locations(cafile=str(client_ca))
        context.load_cert_chain(certfile=str(certificate),keyfile=str(private_key))
        self.socket=context.wrap_socket(self.socket,server_side=True)

class WitnessHandler612(BaseHTTPRequestHandler):
    protocol_version="HTTP/1.1"

    def send_failure(self,status):
        body=canon({"status":"HOLD"})
        self.send_response(status)
        self.send_header("Content-Type","application/json")
        self.send_header("Content-Length",str(len(body)))
        self.send_header("Cache-Control","no-store")
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        if self.path!=PATH:
            self.send_failure(404);return
        peer=self.connection.getpeercert(binary_form=True)
        if (not peer or hashlib.sha256(peer).hexdigest()
            !=self.server.pinned_client_cert_sha256):
            self.send_failure(403);return
        length=self.headers.get("Content-Length","")
        if (not length.isdecimal() or not 1<=int(length)<=MAX_REQUEST
            or self.headers.get("Content-Type","").split(";")[0]!="application/json"):
            self.send_failure(413);return
        try:
            data=self.rfile.read(int(length))
            query=json.loads(data)
            if canon(query)!=data:
                raise Hold("noncanonical signed request")
            q=verify(query,self.server.journal.verifier_public)
            if (q.get("enrollment_digest")!=self.server.journal.enrollment
                or not hex64(q.get("nonce"))
                or q.get("expected_witness_tip")!=self.server.journal.expected_tip):
                raise Hold("stale or unenrolled signed challenge")
            # Read-only source checkpoint accessor; caller cannot supply it.
            checkpoint=self.server.checkpoint_provider()
            if sha(checkpoint)!=q.get("checkpoint_sha256"):
                raise Hold("checkpoint differs from committed source")
            # This invokes the actual SAPPHON-610 BEGIN IMMEDIATE transaction.
            result=self.server.journal.readback(
                query,checkpoint,self.server.journal.expected_tip)
            wire=canon(result)
            if len(wire)>MAX_RESPONSE:
                raise Hold("witness response over limit")
            self.send_response(200)
            self.send_header("Content-Type","application/json")
            self.send_header("Content-Length",str(len(wire)))
            self.send_header("Cache-Control","no-store")
            self.end_headers()
            self.wfile.write(wire)
        except (Hold,ValueError,TypeError,KeyError,json.JSONDecodeError):
            self.send_failure(409)

    def do_GET(self):
        self.send_failure(405)

    def log_message(self,format,*args):
        pass
