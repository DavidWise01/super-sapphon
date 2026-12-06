"""SAPPHON-527 five-UID same-root qualification. External administration NOT established."""
import json, multiprocessing as mp, os, socket, sqlite3, time
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from succession492 import ZERO, digest, public
from protected519 import keywrite
from custodian526 import serve_historical526
from test_custodian526 import CrossUid526Tests
from remote527 import REMOTE_UID,serve_external527,serve_custodian527,serve_pin527

class CrossUid527Tests(CrossUid526Tests):
    def setUp(self):
        self.remote_ready=False
        super().setUp()
        self.stop('pin');self.stop('custodian')
        home=self.root/'remote';home.mkdir(mode=0o711);os.chown(home,REMOTE_UID,REMOTE_UID);home.chmod(0o711)
        k=Ed25519PrivateKey.generate();keywrite(home/'key',k);os.chown(home/'key',REMOTE_UID,REMOTE_UID)
        self.homes['remote']=home
        self.cfg.update({'remote_socket':str(home/'socket'),'remote_public':public(k)})
        self.remote_ready=True
        self.start('remote');self.start('custodian');self.start('pin')

    def start(self,name):
        if not getattr(self,'remote_ready',False):return super().start(name)
        if name=='pin':target,args=serve_pin527,(str(self.homes[name]),self.cfg)
        elif name=='custodian':target,args=serve_custodian527,(str(self.homes[name]),self.cfg['historical_public'])
        elif name=='remote':target,args=serve_external527,(str(self.homes[name]),self.cfg['custodian_public'])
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

    def restart_all(self):
        self.stop_all()
        for name in ('checkpoint','historical','custodian','remote','pin'):self.start(name)

    def test_12_historical_restart_exact_replay(self):
        c,ack=self.first();self.restart_all();self.assertEqual(self.call('pin',certificate=c),('ok',ack))

    def test_23_all_four_ledgers_joint_root_rollback_vulnerability(self):
        self.first();self.stop_all()
        self.delete_all(four=True)
        for name in ('checkpoint','historical','custodian','remote','pin'):self.start(name)
        self.assertEqual(self.tip()[0],'hold')

    def test_24_restart_exact_ack_without_extra_rows(self):
        c,ack=self.first();self.restart_all()
        for _ in range(3):self.assertEqual(self.call('pin',certificate=c),('ok',ack))
        with sqlite3.connect(self.homes['remote']/'remote.sqlite') as db:
            self.assertEqual(db.execute('SELECT COUNT(*) FROM records').fetchone()[0],1)

    def delete_all(self,four=False,remote=False):
        spec=[('pin','pins.sqlite','pins'),('checkpoint','checkpoint.sqlite','checkpoints'),('historical','external.sqlite','history'),('custodian','custodian.sqlite','retained')]
        if not four:spec=spec[:3]
        if remote:spec.append(('remote','remote.sqlite','records'))
        for name,db_name,table in spec:
            with sqlite3.connect(self.homes[name]/db_name) as db:db.execute('DELETE FROM '+table)

    def test_27_fifth_ledger_signed_checkpoint(self):
        self.first()
        with sqlite3.connect(self.homes['remote']/'remote.sqlite') as db:
            self.assertEqual(db.execute('SELECT COUNT(*) FROM records').fetchone()[0],1)
        self.assertEqual(self.tip()[1]['body']['sequence'],1)

    def test_28_external_outage_fail_closed(self):
        self.first();self.stop('remote');self.assertEqual(self.tip()[0],'hold')

    def test_29_four_ledger_rollback_blocked_by_fifth(self):
        self.test_23_all_four_ledgers_joint_root_rollback_vulnerability()

    def test_30_all_five_rollback_undetected_under_same_root(self):
        self.first();self.stop_all();self.delete_all(four=True,remote=True)
        for name in ('checkpoint','historical','custodian','remote','pin'):self.start(name)
        self.assertEqual(self.tip()[1]['body']['tip'],ZERO)  # expected vulnerability

    def test_31_remote_corruption_fails_restart(self):
        self.first();self.stop('remote')
        with sqlite3.connect(self.homes['remote']/'remote.sqlite') as db:db.execute("UPDATE records SET tip='injected'")
        with self.assertRaises(AssertionError):self.start('remote')

    def test_32_remote_rollback_detected_then_exact_recovery(self):
        c,ack=self.first();self.stop('remote')
        with sqlite3.connect(self.homes['remote']/'remote.sqlite') as db:db.execute('DELETE FROM records')
        self.start('remote')
        self.assertEqual(self.tip()[0],'hold')
        self.assertEqual(self.call('recover')[0],'ok')
        self.assertEqual(self.call('pin',certificate=c),('ok',ack))

    def test_33_restart_nonce_replay_inadmissible(self):
        c,ack=self.first();self.restart_all();self.assertEqual(self.call('pin',certificate=c),('ok',ack))
        with sqlite3.connect(self.homes['remote']/'remote.sqlite') as db:self.assertEqual(db.execute('SELECT COUNT(*) FROM records').fetchone()[0],1)

    def test_34_two_sequential_certs_retain_exact_fifth_tip(self):
        c1,_=self.first();c2=self.cert(2,digest(c1),'second')
        self.assertEqual(self.call('pin',certificate=c2)[0],'ok')
        with sqlite3.connect(self.homes['remote']/'remote.sqlite') as db:self.assertEqual(db.execute('SELECT COUNT(*) FROM records').fetchone()[0],2)

if __name__=='__main__':
    import unittest;unittest.main(verbosity=2)