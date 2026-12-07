"""Fresh process starts from retained custody highwater, not a fixture-updated recovery pin."""
import argparse, json
from pathlib import Path
from contextlib import closing
import sqlite3
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from succession492 import Hold, public, ZERO
from succession588 import PinSuccession588
from recovery585 import RecoveryHighwater585
from remote580 import RemoteEnrollmentServer580

class SuccessorWitness588(RecoveryHighwater585):
    def __init__(self, *args, custodian, **kwargs):
        self.custodian588=custodian
        super().__init__(*args,**kwargs)
        self.custodian588.check_source(self.path)

    def recover(self,request):
        response=super().recover(request)
        # Distinct transactions: if acknowledgment fails, request fails CLOSED.
        # An unacknowledged committed receipt cannot be published as final.
        with closing(sqlite3.connect(self.path)) as db:
            row=db.execute('SELECT certificate FROM recovery_anchors585 ORDER BY ordinal DESC LIMIT 1').fetchone()
        if not row:raise Hold('original recovery anchor missing after commit')
        anchor=json.loads(row[0]);self.custodian588.acknowledge(anchor,self.custodian588.expected_tip)
        self.custodian588.check_source(self.path)
        return response

def run(cfg):
    key=lambda s:Ed25519PrivateKey.from_private_bytes(bytes.fromhex(cfg[s]))
    custody=PinSuccession588(cfg['custody_db'],key('custodian'),public(key('recovery')),
        cfg['enrollment_tip'],cfg['floor_tip'],cfg['custody_tip'])
    pinned=custody.audit()['recovery_tip']
    service=SuccessorWitness588(cfg['db'],key('signing'),key('anchor'),public(key('origin')),
      public(key('external')),cfg['enrollment_tip'],cfg['floor_tip'],cfg['read_pin'],
      recovery_anchor_key=key('recovery'),recovery_pin=pinned,custodian=custody)
    with RemoteEnrollmentServer580(('127.0.0.1',0),service,cfg['server_cert'],cfg['server_key'],cfg['ca']) as server:
        a=server.server_address
        Path(cfg['address_file']).write_text(json.dumps({'host':a[0],'port':a[1],
            'audit':service.audit(),'custody':custody.audit()}))
        server.serve_forever(poll_interval=.05)
if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('config');a=p.parse_args()
    run(json.loads(Path(a.config).read_text()))
