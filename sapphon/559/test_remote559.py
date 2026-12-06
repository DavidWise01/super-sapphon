import copy
import os
import socket
import sqlite3
import tempfile
import threading
import unittest
import warnings
from contextlib import closing
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from succession492 import Hold, certified, digest, public
from custody558 import FrozenEnrollment558, provision_record
from detached557 import DetachedOperator557
from cert_fixture555 import certs
from remote559 import Custodian559,CustodianServer559,CustodianClient559

class Remote559Tests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.path=Path(self.tmp.name)
        certs(self.path)
        self.origin=Ed25519PrivateKey.generate();self.operator=Ed25519PrivateKey.generate()
        self.original=certified(self.operator,{'ordinal':1,'original':'frozen history'})
        self.record=provision_record(self.operator,public(self.origin),self.original,'custodian.alpha')
        self.pin=digest(self.record)
        self.enrollment=self.path/'custodian'/'enroll.json';self.db=self.path/'custodian'/'history.sqlite'
        FrozenEnrollment558(self.enrollment,self.pin,'custodian.alpha').install(self.record)
        DetachedOperator557(self.db,self.operator,public(self.operator),digest(self.original),public(self.origin)).enroll(self.original)
        self.start()
    def start(self):
        self.authority=Custodian559(self.enrollment,self.pin,'custodian.alpha',self.db,self.operator)
        self.server=CustodianServer559(('127.0.0.1',0),self.authority,self.path/'server.crt',self.path/'server.key',self.path/'ca.pem')
        self.thread=threading.Thread(target=self.server.serve_forever,daemon=True);self.thread.start()
        self.addCleanup(self.stop)
    def stop(self):
        if getattr(self,'server',None):
            self.server.shutdown();self.server.server_close();self.thread.join(timeout=3);self.server=None
    def client(self,**overrides):
        options={'address':self.server.server_address,'origin_private':self.origin,
            'enrollment_certificate':self.record,'pin':self.pin,'domain':'custodian.alpha',
            'ca':self.path/'ca.pem','cert':self.path/'client.crt','key':self.path/'client.key'}
        options.update(overrides)
        return CustodianClient559(**options)
    def nonce(self,ch='a'):return format(ord(ch)%16,'x')*64
    def test_01_live_mtls_historical_receipt(self):
        self.assertEqual(self.client().read(self.nonce())['body']['original_certificate'],self.original)
    def test_02_original_history_comparison(self):
        self.client().read(self.nonce('b'),self.original)
    def test_03_changed_history_hold(self):
        fake=certified(Ed25519PrivateKey.generate(),{'ordinal':1})
        with self.assertRaises(Hold):self.client().read(self.nonce('c'),fake)
    def test_04_nonce_replay_persistent(self):
        self.client().read(self.nonce('d'))
        with self.assertRaises(Hold):self.client().read(self.nonce('d'))
    def test_05_wrong_origin_enrollment(self):
        with self.assertRaises(Hold):self.client(origin_private=Ed25519PrivateKey.generate())
    def test_06_wrong_pinned_enrollment(self):
        with self.assertRaises(Hold):self.client(pin='0'*64)
    def test_07_wrong_domain(self):
        with self.assertRaises(Hold):self.client(domain='custodian.evil')
    def test_08_substituted_enrollment(self):
        fake=copy.deepcopy(self.record);fake['body']['domain']='custodian.evil'
        with self.assertRaises(Hold):self.client(enrollment_certificate=fake)
    def test_09_wrong_client_identity(self):
        with self.assertRaises(Hold):self.client(cert=self.path/'server.crt',key=self.path/'server.key').read(self.nonce('e'))
    def test_10_unreachable_host_hold(self):
        client=self.client();self.stop()
        with self.assertRaises(Hold):client.read(self.nonce('f'))
    def test_11_restart_nonce_replay(self):
        self.client().read(self.nonce('g'));self.stop();self.start()
        with self.assertRaises(Hold):self.client().read(self.nonce('g'))
        self.client().read(self.nonce('h'))
    def test_12_origin_database_reset_does_not_override_external_checkpoint(self):
        fake=certified(self.operator,{'ordinal':1,'original':'replacement'})
        with self.assertRaises(Hold):self.client().read(self.nonce('i'),fake)
    def test_13_remote_history_truncation_hold(self):
        with closing(sqlite3.connect(self.db)) as db:
            db.execute('DELETE FROM floor');db.commit()
        with self.assertRaises(Hold):self.client().read(self.nonce('j'))
    def test_14_remote_history_reset_fails_service_restart(self):
        self.stop()
        with closing(sqlite3.connect(self.db)) as db:
            db.execute('DELETE FROM floor');db.commit()
        with self.assertRaises(Hold):self.start()
    def test_15_remote_enrollment_replacement_hold(self):
        self.enrollment.write_text('{}')
        with self.assertRaises(Hold):self.client().read(self.nonce('k'))
    def test_16_replaced_trust_anchor_counterexample(self):
        self.stop()
        new_op=Ed25519PrivateKey.generate();fake=certified(new_op,{'ordinal':1,'original':'new genesis'})
        new_record=provision_record(new_op,public(self.origin),fake,'custodian.alpha')
        self.enrollment.unlink();FrozenEnrollment558(self.enrollment,digest(new_record),'custodian.alpha').install(new_record)
        with closing(sqlite3.connect(self.db)) as db:
            db.execute('DELETE FROM consumed');db.execute('DELETE FROM floor');db.commit()
        DetachedOperator557(self.db,new_op,public(new_op),digest(fake),public(self.origin)).enroll(fake)
        self.operator=new_op;self.record=new_record;self.pin=digest(new_record);self.start()
        self.assertEqual(self.client().read(self.nonce('l'),fake)['body']['original_certificate'],fake)
        with self.assertRaises(Hold):CustodianClient559(self.server.server_address,self.origin,self.record,digest(provision_record(Ed25519PrivateKey.generate(),public(self.origin),fake,'custodian.alpha')),'custodian.alpha',self.path/'ca.pem',self.path/'client.crt',self.path/'client.key')

if __name__=='__main__':unittest.main(verbosity=2)
