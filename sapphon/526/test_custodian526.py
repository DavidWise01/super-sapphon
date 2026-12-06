"""SAPPHON-526 separate-UID local custody qualification (shared-root remains HOLD)."""
import json, multiprocessing as mp, os, socket, sqlite3, time
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from succession492 import ZERO, digest, public
from protected519 import keywrite
from test_external525 import CrossUid525Tests
from external525 import EXTERNAL_UID
from custodian526 import (CUSTODIAN_UID,serve_custodian526,serve_historical526,serve_pin526)

class CrossUid526Tests(CrossUid525Tests):
    def setUp(self):
        self.custodian_ready=False
        super().setUp()
        self.stop('pin');self.stop('historical')
        home=self.root/'custodian';home.mkdir(mode=0o711);os.chown(home,CUSTODIAN_UID,CUSTODIAN_UID);home.chmod(0o711)
        k=Ed25519PrivateKey.generate();keywrite(home/'key',k);os.chown(home/'key',CUSTODIAN_UID,CUSTODIAN_UID)
        self.homes['custodian']=home
        self.cfg.update({'custodian_socket':str(home/'socket'),'custodian_public':public(k)})
        self.custodian_ready=True
        self.start('historical');self.start('custodian');self.start('pin')

    def start(self,name):
        if not getattr(self,'custodian_ready',False):return super().start(name)
        if name=='pin':target,args=serve_pin526,(str(self.homes[name]),self.cfg)
        elif name=='historical':target,args=serve_historical526,(str(self.homes[name]),self.cfg['checkpoint_public'])
        elif name=='custodian':target,args=serve_custodian526,(str(self.homes[name]),self.cfg['historical_public'])
        else:return super().start(name)
        p=mp.Process(target=target,args=args);p.start();self.proc[name]=p
        sock=self.homes[name]/'socket'
        for _ in range(150):
            if not p.is_alive():raise AssertionError(f'{name} exited: {p.exitcode}')
            if sock.exists():
                try:
                    with socket.socket(socket.AF_UNIX) as s:s.settimeout(.1);s.connect(str(sock));return
                except OSError:pass
            time.sleep(.015)
        raise AssertionError(f'{name} did not start')

    def test_12_historical_restart_exact_replay(self):
        c,ack=self.first();self.stop_all()
        for name in ("historical","checkpoint","custodian","pin"):self.start(name)
        self.assertEqual(self.call("pin",certificate=c),("ok",ack))

    def test_17_all_three_ledgers_joint_root_rollback_still_undetected(self):
        self.first();self.stop_all()
        for name,table in [('pin','pins'),('checkpoint','checkpoints'),('historical','history')]:
            db=self.homes[name]/('pins.sqlite' if name=='pin' else 'checkpoint.sqlite' if name=='checkpoint' else 'external.sqlite')
            with sqlite3.connect(db) as conn:conn.execute('DELETE FROM '+table)
        for name in ('checkpoint','historical','custodian','pin'):self.start(name)
        self.assertEqual(self.tip()[0],'hold')  # 526 closes 525's three-ledger rollback gap

    def test_19_custodian_signature_and_tip(self):
        self.first()
        with sqlite3.connect(self.homes['custodian']/'custodian.sqlite') as db:
            self.assertEqual(db.execute('SELECT COUNT(*) FROM retained').fetchone()[0],1)
        self.assertEqual(self.tip()[1]['body']['sequence'],1)

    def test_20_custodian_outage_fails_closed(self):
        self.first();self.stop('custodian')
        self.assertEqual(self.tip()[0],'hold')
        self.assertEqual(self.call('pin',certificate=self.cert(2,'bad','n2'))[0],'hold')

    def test_21_custodian_rollback_with_local_records_surviving(self):
        self.first();self.stop('custodian')
        with sqlite3.connect(self.homes['custodian']/'custodian.sqlite') as db:db.execute('DELETE FROM retained')
        self.start('custodian')
        self.assertEqual(self.tip()[0],'hold')
        self.assertEqual(self.call('recover')[0],'ok')  # only original exact signed historical row
        self.assertEqual(self.tip()[1]['body']['sequence'],1)

    def test_22_three_ledgers_rollback_with_custodian_surviving(self):
        self.test_17_all_three_ledgers_joint_root_rollback_still_undetected()

    def test_23_all_four_ledgers_joint_root_rollback_vulnerability(self):
        self.first();self.stop_all()
        for name,db_name,table in [('pin','pins.sqlite','pins'),('checkpoint','checkpoint.sqlite','checkpoints'),('historical','external.sqlite','history'),('custodian','custodian.sqlite','retained')]:
            with sqlite3.connect(self.homes[name]/db_name) as db:db.execute('DELETE FROM '+table)
        for name in ('checkpoint','historical','custodian','pin'):self.start(name)
        self.assertEqual(self.tip()[1]['body']['tip'],ZERO) # expected shared-root weakness

    def test_24_restart_exact_ack_without_extra_rows(self):
        cert,ack=self.first();self.stop_all()
        for name in ('checkpoint','historical','custodian','pin'):self.start(name)
        for _ in range(3):self.assertEqual(self.call('pin',certificate=cert),('ok',ack))
        with sqlite3.connect(self.homes['custodian']/'custodian.sqlite') as db:
            self.assertEqual(db.execute('SELECT COUNT(*) FROM retained').fetchone()[0],1)

    def test_25_corrupted_custodian_ack_rejects_restart(self):
        self.first();self.stop('custodian')
        with sqlite3.connect(self.homes['custodian']/'custodian.sqlite') as db:db.execute("UPDATE retained SET tip='evil'")
        with self.assertRaises(AssertionError):self.start('custodian')

    def test_26_second_entry_pinned_to_original_custodian_tip(self):
        c1,_=self.first();c2=self.cert(2,digest(c1),'two')
        self.assertEqual(self.call('pin',certificate=c2)[0],'ok')
        self.assertEqual(self.tip()[1]['body']['sequence'],2)
        with sqlite3.connect(self.homes['custodian']/'custodian.sqlite') as db:
            self.assertEqual(db.execute('SELECT COUNT(*) FROM retained').fetchone()[0],2)

if __name__=='__main__':
    import unittest;unittest.main(verbosity=2)