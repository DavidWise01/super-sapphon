"""SAPPHON-525 local cross-UID reference; independent authority remains HOLD."""
import json, multiprocessing as mp, os, socket, sqlite3, time
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from succession492 import ZERO, public
from protected519 import keywrite, response
from test_checkpoint524 import CrossUid524Tests
from checkpoint524 import WITNESS_UID
from external525 import EXTERNAL_UID, serve_historical525, serve_pin525, serve_checkpoint525

class CrossUid525Tests(CrossUid524Tests):
    def setUp(self):
        self.ext_ready=False
        super().setUp()
        self.stop('pin');self.stop('checkpoint')
        home=self.root/'historical';home.mkdir(mode=0o711);os.chown(home,EXTERNAL_UID,EXTERNAL_UID);home.chmod(0o711)
        k=Ed25519PrivateKey.generate()
        keywrite(home/'key',k);os.chown(home/'key',EXTERNAL_UID,EXTERNAL_UID)
        self.homes['historical']=home
        self.cfg.update({'historical_socket':str(home/'socket'),'historical_public':public(k)})
        self.ext_ready=True
        self.start('historical');self.start('checkpoint');self.start('pin')

    def start(self,name):
        if not getattr(self,'ext_ready',False):return super().start(name)
        if name=='historical':target,args=serve_historical525,(str(self.homes[name]),self.cfg['checkpoint_public'])
        elif name=='checkpoint':target,args=serve_checkpoint525,(str(self.homes[name]),self.cfg['pin_public'])
        elif name=='pin':target,args=serve_pin525,(str(self.homes[name]),self.cfg)
        else:raise AssertionError('unknown role')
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

    def test_08_joint_root_rollback_not_detectable_without_external_source(self):
        self.first();self.stop('pin');self.stop('checkpoint')
        for name,table in [('pin','pins'),('checkpoint','checkpoints')]:
            db=self.homes[name]/('pins.sqlite' if name=='pin' else 'checkpoint.sqlite')
            with sqlite3.connect(db) as conn:conn.execute('DELETE FROM '+table)
        self.start('checkpoint');self.start('pin')
        self.assertEqual(self.tip()[0],'hold')
        self.assertEqual(self.call('pin',certificate=self.cert(1,ZERO,'forged-new'))[0],'hold')

    def test_11_historical_outage_fail_closed(self):
        self.first();self.stop('historical');self.assertEqual(self.tip()[0],'hold')

    def test_12_historical_restart_exact_replay(self):
        c,ack=self.first();self.stop_all();self.start('historical');self.start('checkpoint');self.start('pin')
        self.assertEqual(self.call('pin',certificate=c),('ok',ack))

    def test_13_historical_rollback_detected(self):
        self.first();self.stop('historical')
        with sqlite3.connect(self.homes['historical']/'external.sqlite') as conn:conn.execute('DELETE FROM history')
        self.start('historical');self.assertEqual(self.tip()[0],'hold')

    def test_14_crash_before_historical_anchor_then_exact_recovery(self):
        # Persist original pin and local checkpoint without writing historical witness.
        from test_checkpoint524 import offline_pin
        self.stop('pin')
        c=self.cert(1,ZERO,'t1')
        parent,child=mp.Pipe(False)
        p=mp.Process(target=offline_pin,args=(str(self.homes['pin']),public(self.highkey),c,child))
        p.start();child.close();status,ack=parent.recv();p.join();parent.close();self.assertEqual(status,'ok')
        from protected519 import response as r
        # The checkpoint only permits PIN_UID; this process is root, use a test worker.
        def checkpoint_worker(sock,ack,pipe):
            os.setgroups([]);os.setgid(65522);os.setuid(65522)
            try:pipe.send(('ok',r(sock,{'op':'anchor','pin':ack})))
            except Exception as exc:pipe.send(('hold',str(exc)))
            finally:pipe.close()
        parent,child=mp.Pipe(False)
        p=mp.Process(target=checkpoint_worker,args=(str(self.homes['checkpoint']/'socket'),ack,child));p.start();child.close()
        status,cert=parent.recv();p.join();parent.close();self.assertEqual(status,'ok')
        self.start('pin')
        self.assertEqual(self.tip()[0],'hold')
        self.assertEqual(self.call('recover')[0],'ok')
        self.assertEqual(self.call('pin',certificate=c),('ok',ack))

    def test_15_external_record_substitution_fails_startup(self):
        self.first();self.stop('historical')
        with sqlite3.connect(self.homes['historical']/'external.sqlite') as db:
            db.execute("UPDATE history SET tip='substituted'")
        with self.assertRaises(AssertionError):self.start('historical')

    def test_16_historical_preserved_after_two_local_rollbacks(self):
        c,_=self.first();c2=self.cert(2,__import__('succession492').digest(c),'t2')
        self.assertEqual(self.call('pin',certificate=c2)[0],'ok')
        self.stop('pin');self.stop('checkpoint')
        for name,table in [('pin','pins'),('checkpoint','checkpoints')]:
            db=self.homes[name]/('pins.sqlite' if name=='pin' else 'checkpoint.sqlite')
            with sqlite3.connect(db) as conn:conn.execute('DELETE FROM '+table+' WHERE sequence=2')
        self.start('checkpoint');self.start('pin')
        self.assertEqual(self.tip()[0],'hold')

    def test_17_all_three_ledgers_joint_root_rollback_still_undetected(self):
        self.first();self.stop_all()
        for name,table in [('pin','pins'),('checkpoint','checkpoints'),('historical','history')]:
            db=self.homes[name]/('pins.sqlite' if name=='pin' else 'checkpoint.sqlite' if name=='checkpoint' else 'external.sqlite')
            with sqlite3.connect(db) as conn:conn.execute('DELETE FROM '+table)
        self.start('historical');self.start('checkpoint');self.start('pin')
        self.assertEqual(self.tip()[1]['body']['tip'],ZERO)
        # EXPECTED VULNERABILITY: root could replace all three local histories.

    def test_18_exact_acknowledgment_replayed_without_extra_witness_rows(self):
        cert,ack=self.first()
        for _ in range(3):self.assertEqual(self.call('pin',certificate=cert),('ok',ack))
        with sqlite3.connect(self.homes['historical']/'external.sqlite') as db:
            self.assertEqual(db.execute('SELECT COUNT(*) FROM history').fetchone()[0],1)

if __name__=='__main__':import unittest;unittest.main(verbosity=2)
