"""Selected SAPPHON-588 fresh-process signed-pin-succession adversarial checks."""
import json,sqlite3,subprocess,sys,time,unittest
from pathlib import Path
from contextlib import closing
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization
from test_server587 import Server587Tests
from succession492 import Hold, ZERO, public, certified
from succession588 import PinSuccession588
from recovery584 import RecoveryClient584

class Succession588Tests(Server587Tests):
    def setUp(self):
        self.custodian_key=Ed25519PrivateKey.generate()
        self.custody_tip=ZERO
        super().setUp()
        self.custody_db=self.root/'custodian588.db'
        self.escrow=PinSuccession588(self.custody_db,self.custodian_key,public(self.rkey),self.enrollment_tip,self.ftip,ZERO)

    def _stop_process(self):
        return super()._stop_process()

    def _launch(self):
        self._stop_process()
        raw=lambda k:k.private_bytes(serialization.Encoding.Raw,serialization.PrivateFormat.Raw,serialization.NoEncryption()).hex()
        cfg=dict(db=str(self.pdb),signing=raw(self.fkey),anchor=raw(self.ak),origin=raw(self.origin),
          external=raw(self.external_key),recovery=raw(self.rkey),custodian=raw(self.custodian_key),
          custody_db=str(self.custody_db),custody_tip=self.custody_tip,
          enrollment_tip=self.enrollment_tip,floor_tip=self.ftip,read_pin=self.pin,
          server_cert=str(self.root/'server.crt'),server_key=str(self.root/'server.key'),
          ca=str(self.root/'ca.pem'),address_file=str(self.root/'address588.json'))
        (self.root/'config588.json').write_text(json.dumps(cfg))
        addr=Path(cfg['address_file']);addr.unlink(missing_ok=True)
        self.child587=subprocess.Popen([sys.executable,'-W','error::ResourceWarning',str(Path(__file__).with_name('server588.py')),
            str(self.root/'config588.json')],cwd=str(Path(__file__).parent),stdout=subprocess.DEVNULL,stderr=subprocess.PIPE)
        for _ in range(160):
            if addr.exists():break
            if self.child587.poll() is not None:
                raise AssertionError('fresh successor refused startup: '+self.child587.stderr.read().decode()[-2000:])
            time.sleep(.025)
        if not addr.exists():raise AssertionError('fresh successor did not start')
        a=json.loads(addr.read_text());self.server_audit=a['audit'];self.server_custody=a['custody']
        self.client587=RecoveryClient584((a['host'],a['port']),self.origin,public(self.fkey),public(self.external_key),
           self.enrollment_tip,self.ftip,self.hpin,self.fp,self.root/'ca.pem',self.root/'client.crt',self.root/'client.key',anchor_public=public(self.ak))
        return a

    def _init(self):
        self._read('a'*64);self._provision_stop();self._launch()

    def _refresh_custody(self):
        # The already enrolled custodian's signed journal is the only source of the pin.
        with closing(sqlite3.connect(self.custody_db)) as db:
            row=db.execute('SELECT custody_tip FROM pin_succession588 ORDER BY ordinal DESC LIMIT 1').fetchone()
        self.custody_tip=row[0] if row else ZERO
        self.escrow.expected_tip=self.custody_tip
        return self.escrow.audit()

    def test_01_process_restart_from_custody(self):
        self._init();self.assertEqual(self.client587.recover('a'*64,self.pin,'b'*64)['body']['nonce'],'a'*64)
        s=self._refresh_custody();self.assertEqual(s['count'],1)
        self._stop_process();self._launch()
        self.assertEqual(self.server_audit['recovery_tip'],s['recovery_tip'])
        self.assertEqual(self.server_custody['custody_tip'],self.custody_tip)

    def test_02_advance_twice_no_manual_recovery_pin(self):
        self._init();self.client587.recover('a'*64,self.pin,'b'*64)
        self._refresh_custody();self._stop_process();self._launch()
        self.client587.recover('a'*64,self.pin,'c'*64)
        s=self._refresh_custody();self.assertEqual(s['count'],2)
        self._stop_process();self._launch();self.assertEqual(self.server_audit['recovery_count'],2)

    def test_03_stale_custody_tip_denied(self):
        self._init();self.client587.recover('a'*64,self.pin,'b'*64)
        self._stop_process()  # caller still retains old ZERO pin
        with self.assertRaises(AssertionError):self._launch()

    def test_04_deleted_recovery_source_denied(self):
        self._init();self.client587.recover('a'*64,self.pin,'b'*64)
        self._refresh_custody();self._stop_process()
        with closing(sqlite3.connect(self.pdb)) as db:
            db.execute('DELETE FROM recovery584');db.execute('DELETE FROM recovery_anchors585');db.commit()
        with self.assertRaises(AssertionError):self._launch()

    def test_05_custody_history_deleted_pin_survives(self):
        self._init();self.client587.recover('a'*64,self.pin,'b'*64)
        self._refresh_custody();self._stop_process()
        with closing(sqlite3.connect(self.custody_db)) as db:
            db.execute('DELETE FROM pin_succession588');db.commit()
        with self.assertRaises(AssertionError):self._launch()

    def test_06_substituted_custodian_signing_key(self):
        self._init();self.client587.recover('a'*64,self.pin,'b'*64)
        self._refresh_custody();self._stop_process()
        self.custodian_key=Ed25519PrivateKey.generate()
        with self.assertRaises(AssertionError):self._launch()

    def test_07_corrupted_original_custody_certificate(self):
        self._init();self.client587.recover('a'*64,self.pin,'b'*64)
        self._refresh_custody();self._stop_process()
        with closing(sqlite3.connect(self.custody_db)) as db:
            db.execute('UPDATE pin_succession588 SET certificate=?',(b'{}',));db.commit()
        with self.assertRaises(AssertionError):self._launch()

    def test_08_recovery_nonce_replay_after_successor_restart(self):
        self._init();self.client587.recover('a'*64,self.pin,'b'*64)
        self._refresh_custody();self._stop_process();self._launch()
        with self.assertRaises(Hold):self.client587.recover('a'*64,self.pin,'b'*64)

    def test_09_pending_unacknowledged_recovery_denied(self):
        self._read('a'*64);self._recover() # original witness has committed recovery but not custody acknowledgment
        self._provision_stop()
        with self.assertRaises(AssertionError):self._launch()

    def test_10_forged_anchor_rejected(self):
        forged=certified(Ed25519PrivateKey.generate(),{'protocol':'SAPPHON-585-atomic-recovery-highwater-v1',
            'ordinal':1,'previous':ZERO,'enrollment_tip':self.enrollment_tip,'floor_tip':self.ftip})
        with self.assertRaises(Hold):self.escrow.acknowledge(forged,ZERO)

    def test_11_predecessor_conflict_denied(self):
        self._init();self.client587.recover('a'*64,self.pin,'b'*64);self._refresh_custody()
        with closing(sqlite3.connect(self.pdb)) as db:
            raw=db.execute('SELECT certificate FROM recovery_anchors585 LIMIT 1').fetchone()[0]
        with self.assertRaises(Hold):self.escrow.acknowledge(json.loads(raw),self.custody_tip)

    def test_12_retained_anchor_substitution_denied(self):
        self._init();self.client587.recover('a'*64,self.pin,'b'*64);self._refresh_custody();self._stop_process()
        with closing(sqlite3.connect(self.custody_db)) as db:
            db.execute('UPDATE pin_succession588 SET anchor=?',(b'{}',));db.commit()
        with self.assertRaises(AssertionError):self._launch()

if __name__=='__main__':
    import argparse
    p=argparse.ArgumentParser();p.add_argument('--start',type=int,default=1);p.add_argument('--end',type=int,default=12)
    a=p.parse_args();names=[n for n in sorted(vars(Succession588Tests)) if n.startswith('test_') and a.start<=int(n.split('_')[1])<=a.end]
    result=unittest.TextTestRunner(verbosity=2).run(unittest.TestSuite(Succession588Tests(n) for n in names))
    sys.exit(0 if result.wasSuccessful() else 1)
