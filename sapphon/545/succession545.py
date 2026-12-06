"""SAPPHON-545: multi-epoch witness-key succession with externally supplied expected tip.

Local reference only. Immutable third-party checkpoint / separate administrator NOT proven.
Each transition requires predecessor, successor and operator signatures over exactly
one body; append-only chain and caller-held historical highwater are checked on open.
"""
import json
import secrets
import sqlite3
from succession492 import Hold, ZERO, digest, public, certified, verify, canonical, sign

PROTOCOL='SAPPHON-545-witness-succession-v1'

def _hex(s):
    return isinstance(s,str) and len(s)==64 and all(c in '0123456789abcdef' for c in s)

def _verify_transition(cert, old_pk, new_pk, operator_pk):
    if not isinstance(cert,dict) or set(cert)!={'body','signatures'}:raise Hold('transition schema invalid')
    b=cert['body']; sig=cert['signatures']
    if not isinstance(b,dict) or set(b)!={'protocol','epoch','previous','old_public','new_public','operator_public','historical_floor','nonce'}:raise Hold('transition body invalid')
    if b['protocol']!=PROTOCOL or b['old_public']!=old_pk or b['new_public']!=new_pk or b['operator_public']!=operator_pk or not _hex(b['historical_floor']) or not _hex(b['nonce']):raise Hold('transition identity invalid')
    if new_pk==old_pk or not _hex(new_pk) or not isinstance(sig,dict) or set(sig)!={'old','new','operator'}:raise Hold('transition missing consent')
    for role,pk in [('old',old_pk),('new',new_pk),('operator',operator_pk)]:
        if not verify(pk,b,sig[role]):raise Hold('transition signature invalid: '+role)
    return b

class Succession545:
    def __init__(self,path,genesis_public,operator_public,expected_tip=ZERO):
        if not _hex(genesis_public) or not _hex(operator_public) or not _hex(expected_tip):raise Hold('invalid pinned enrollment')
        self.genesis=genesis_public;self.operator=operator_public
        self.db=sqlite3.connect(str(path),timeout=10,isolation_level=None)
        self.db.execute('PRAGMA journal_mode=DELETE');self.db.execute('PRAGMA synchronous=FULL')
        self.db.execute('CREATE TABLE IF NOT EXISTS transitions (epoch INTEGER PRIMARY KEY, predecessor TEXT NOT NULL, receipt TEXT NOT NULL, tip TEXT NOT NULL)')
        try:self.check(expected_tip)
        except BaseException:self.close();raise
    def audit(self):
        old=self.genesis;tip=ZERO;epoch=0;seen={old}
        for n,prev,raw,newtip in self.db.execute('SELECT epoch,predecessor,receipt,tip FROM transitions ORDER BY epoch'):
            try: cert=json.loads(raw)
            except (ValueError,TypeError) as e:raise Hold('corrupt transition record') from e
            if raw!=canonical(cert).decode():raise Hold('noncanonical transition')
            b=_verify_transition(cert,old,cert.get('body',{}).get('new_public'),self.operator)
            if n!=epoch+1 or b['epoch']!=n or prev!=tip or b['previous']!=tip or newtip!=digest(cert) or b['new_public'] in seen:raise Hold('succession ancestry mismatch')
            if b['historical_floor']!=tip:raise Hold('historical predecessor mismatch')
            old=b['new_public'];seen.add(old);epoch=n;tip=newtip
        return {'epoch':epoch,'public':old,'tip':tip}
    def check(self,expected_tip):
        state=self.audit()
        if state['tip']!=expected_tip:raise Hold('external retained-tip mismatch')
        return state
    def rotate(self,old_private,new_private,operator_private,nonce=None,*,expected_tip):
        nonce=nonce or secrets.token_hex(32)
        if not _hex(nonce):raise Hold('invalid nonce')
        self.db.execute('BEGIN IMMEDIATE')
        try:
            state=self.check(expected_tip)
            if public(old_private)!=state['public'] or public(operator_private)!=self.operator:raise Hold('unapproved signer')
            nextpk=public(new_private)
            b={'protocol':PROTOCOL,'epoch':state['epoch']+1,'previous':state['tip'],'historical_floor':state['tip'],'old_public':state['public'],'new_public':nextpk,'operator_public':self.operator,'nonce':nonce}
            cert={'body':b,'signatures':{'old':sign(old_private,b),'new':sign(new_private,b),'operator':sign(operator_private,b)}}
            _verify_transition(cert,state['public'],nextpk,self.operator)
            tip=digest(cert)
            self.db.execute('INSERT INTO transitions VALUES (?,?,?,?)',(b['epoch'],state['tip'],canonical(cert).decode(),tip))
            self.db.execute('COMMIT')
            return {'certificate':cert,'tip':tip,'epoch':b['epoch'],'public':nextpk}
        except BaseException:
            if self.db.in_transaction:self.db.execute('ROLLBACK')
            raise
    def readback(self,nonce,expected_tip):
        if not _hex(nonce):raise Hold('invalid challenge nonce')
        s=self.check(expected_tip)
        return {'protocol':PROTOCOL,'nonce':nonce,'state':s}
    def close(self):self.db.close()