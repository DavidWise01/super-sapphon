"""SAPPHON-587: fresh-process authenticated recovery witness.
Keys are fixture-provided. A separate process is NOT independent administration.
"""
import argparse,json,os,signal,sys
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from succession492 import public
from recovery585 import RecoveryHighwater585
from remote580 import RemoteEnrollmentServer580

def run(cfg):
    key=lambda s:Ed25519PrivateKey.from_private_bytes(bytes.fromhex(cfg[s]))
    service=RecoveryHighwater585(cfg['db'],key('signing'),key('anchor'),public(key('origin')),
      public(key('external')),cfg['enrollment_tip'],cfg['floor_tip'],cfg['read_pin'],
      recovery_anchor_key=key('recovery'),recovery_pin=cfg['recovery_pin'])
    service.audit()
    with RemoteEnrollmentServer580(('127.0.0.1',0),service,cfg['server_cert'],cfg['server_key'],cfg['ca']) as server:
        address=server.server_address
        # Durable pipe to parent: port + initial audit; no secrets in this readback.
        Path(cfg['address_file']).write_text(json.dumps({'host':address[0],'port':address[1], 'audit':service.audit()}))
        server.serve_forever(poll_interval=.05)

if __name__=='__main__':
    args=argparse.ArgumentParser();args.add_argument('config');a=args.parse_args()
    run(json.loads(Path(a.config).read_text()))
