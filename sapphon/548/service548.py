"""SAPPHON-548: remote response-signing-key succession with retained epoch witness.
Local reference: two ledgers under one administrator; no independent finality.
"""
import json, secrets, sqlite3, threading
from pathlib import Path
from succession492 import Hold, ZERO, public, sign, verify, certified, digest, canonical
from succession545 import _hex

PROTOCOL='SAPPHON-548-service-key-v1'

def transition(old_key,new_key,operator_key,state,nonce):
    if not _hex(nonce):raise Hold('invalid service nonce')
    body={'protocol':PROTOCOL,'epoch':state['epoch']+1,'previous':state['tip'],
          'old_public':state['public'],'new_public':public(new_key),
          'operator_public':public(operator_key),'remote_epoch_tip':state['remote_epoch_tip'],
          'nonce':nonce}
    return {'body':body,'signatures':{'old':sign(old_key,body),'new':sign(new_key,body),'operator':sign(operator_key,body)}}

def check_certificate(cert,previous,operator,remote_tip):
    if not isinstance(cert,dict) or set(cert)!={'body','signatures'}:raise Hold('invalid service certificate')
    b=cert['body']; s=cert['signatures']
    fields={'protocol','epoch','previous','old_public','new_public','operator_public','remote_epoch_tip','nonce'}
    if not isinstance(b,dict) or set(b)!=fields or not isinstance(s,dict) or set(s)!={'old','new','operator'}:raise Hold('service certificate schema')
    if (b['protocol']!=PROTOCOL or b['epoch']!=previous['epoch']+1 or b['previous']!=previous['tip']
        or b['old_public']!=previous['public'] or b['operator_public']!=operator
        or b['remote_epoch_tip']!=remote_tip or b['old_public']==b['new_public']
        or not _hex(b['nonce']) or not _hex(b['new_public'])):raise Hold('service succession ancestry')
    for role,key in [('old',previous['public']),('new',b['new_public']),('operator',operator)]:
        if not verify(key,b,s[role]):raise Hold('service succession signature: '+role)
    return b

class ServiceKey548:
    def __init__(self,source_path,retained_path,genesis_public,operator_public,remote_epoch_source,active_private):
        self.source_path=Path(source_path);self.retained_path=Path(retained_path)
        self.genesis=genesis_public;self.operator=operator_public;self.remote=remote_epoch_source
        self.active=active_private;self.lock=threading.RLock()
        if not _hex(genesis_public) or not _hex(operator_public):raise Hold('invalid enrollment')
        for path,table in ((self.source_path,'rotations'),(self.retained_path,'retained')):
            db=self.connect(path)
            try:db.execute(f'CREATE TABLE IF NOT EXISTS {table} (epoch INTEGER PRIMARY KEY, tip TEXT NOT NULL, receipt TEXT NOT NULL)')
            finally:db.close()
        self.audit()
    @staticmethod
    def connect(path):
        db=sqlite3.connect(str(path),isolation_level=None,timeout=5)
        try:
            db.execute('PRAGMA synchronous=FULL')
            db.execute('PRAGMA journal_mode=DELETE')
            return db
        except BaseException:
            db.close()
            raise
    def state(self):return {'epoch':0,'tip':ZERO,'public':self.genesis,'remote_epoch_tip':self.remote.audit()['tip']}
    def _scan(self,db,table,remote_tip):
        state={'epoch':0,'tip':ZERO,'public':self.genesis,'remote_epoch_tip':remote_tip};seen={self.genesis};nonces=set()
        for epoch,stored,raw in db.execute(f'SELECT epoch,tip,receipt FROM {table} ORDER BY epoch'):
            try:cert=json.loads(raw)
            except (ValueError,TypeError) as e:raise Hold('invalid stored service receipt') from e
            if raw!=canonical(cert).decode() or not isinstance(epoch,int):raise Hold('noncanonical service receipt')
            body=check_certificate(cert,state,self.operator,remote_tip)
            if epoch!=body['epoch'] or stored!=digest(cert) or body['new_public'] in seen or body['nonce'] in nonces:raise Hold('service receipt chain mismatch')
            seen.add(body['new_public']);nonces.add(body['nonce'])
            state={'epoch':epoch,'tip':stored,'public':body['new_public'],'remote_epoch_tip':remote_tip}
        return state
    def audit(self):
        with self.lock:
            rt=self.remote.audit()['tip']
            src=self.connect(self.source_path)
            try:
                ret=self.connect(self.retained_path)
                try:
                    local=self._scan(src,'rotations',rt)
                    held=self._scan(ret,'retained',rt)
                finally:ret.close()
            finally:src.close()
            if local!=held:raise Hold('retained service signing-key highwater mismatch')
            if public(self.active)!=local['public']:raise Hold('active signing key not enrolled')
            return local
    def rotate(self,new_private,operator_private,nonce,interrupt=None):
        with self.lock:
            state=self.audit()
            if public(operator_private)!=self.operator:raise Hold('wrong operator')
            cert=transition(self.active,new_private,operator_private,state,nonce)
            check_certificate(cert,state,self.operator,state['remote_epoch_tip'])
            # Persist original receipt locally then retained: non-atomic recovery only.
            for path,table in ((self.source_path,'rotations'),(self.retained_path,'retained')):
                db=self.connect(path)
                try:
                    db.execute('BEGIN IMMEDIATE')
                    if self._scan(db,table,state['remote_epoch_tip'])!=state:raise Hold('concurrent service head changed')
                    db.execute(f'INSERT INTO {table} VALUES(?,?,?)',(cert['body']['epoch'],digest(cert),canonical(cert).decode()))
                    db.execute('COMMIT')
                except BaseException:
                    if db.in_transaction:db.execute('ROLLBACK')
                    raise
                finally:db.close()
                if table=='rotations' and interrupt=='after_local':raise Hold('interrupted before retained service highwater')
            self.active=new_private
            return self.audit()
    def recover_one(self,new_private):
        with self.lock:
            rt=self.remote.audit()['tip']
            db=self.connect(self.source_path)
            try:
                local=self._scan(db,'rotations',rt)
                raw=db.execute('SELECT receipt FROM rotations ORDER BY epoch DESC LIMIT 1').fetchone()
            finally:db.close()
            db=self.connect(self.retained_path)
            try:ret=self._scan(db,'retained',rt)
            finally:db.close()
            if local==ret:
                if public(self.active)!=local['public']:self.active=new_private
                return {'recovered':False,'state':self.audit()}
            if local['epoch']!=ret['epoch']+1 or local['public']!=public(new_private) or not raw:raise Hold('service recovery requires exact one receipt')
            cert=json.loads(raw[0]);check_certificate(cert,ret,self.operator,rt)
            db=self.connect(self.retained_path)
            try:
                db.execute('BEGIN IMMEDIATE')
                if self._scan(db,'retained',rt)!=ret:raise Hold('retained service tip changed')
                db.execute('INSERT INTO retained VALUES(?,?,?)',(local['epoch'],local['tip'],canonical(cert).decode()))
                db.execute('COMMIT')
            except BaseException:
                if db.in_transaction:db.execute('ROLLBACK')
                raise
            finally:db.close()
            self.active=new_private
            return {'recovered':True,'state':self.audit()}
    def signed_readback(self,nonce):
        if not _hex(nonce):raise Hold('bad readback nonce')
        state=self.audit()
        # The client independently verifies signature and the pinned expected key.
        return certified(self.active,{'protocol':PROTOCOL,'nonce':nonce,'state':state})

def verify_readback(certificate,nonce,expected_state):
    if not isinstance(certificate,dict) or set(certificate)!={'body','signature'}:raise Hold('readback certificate schema')
    b=certificate['body']
    if b!={'protocol':PROTOCOL,'nonce':nonce,'state':expected_state} or not verify(expected_state['public'],b,certificate['signature']):raise Hold('signed service readback mismatch')
    return expected_state
