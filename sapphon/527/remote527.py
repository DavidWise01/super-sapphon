"""SAPPHON-527: fifth history checkpoint behind a separately keyed UID service.

This is an isolation *reference*, not an independently administered host. A
shared root can still erase all five ledgers or replace enrollment keys.
"""
import json, os, secrets
from pathlib import Path
from succession492 import ZERO, Hold, certified, canonical, digest, public
from protected508 import verify_cert
from protected519 import dbopen, keyread, serve, response
from protected523 import HIGH_UID, PIN_UID, PinService523
from custodian526 import (Custodian526, CustodiedPin526, CUSTODIAN_UID,
                          ANCHOR as CUSTODIAN_ANCHOR, serve_historical526)

REMOTE_UID = 65526
ANCHOR = 'SAPPHON-527-remote-retention-v1'
TIP = 'SAPPHON-527-remote-tip-v1'
RECORD = 'SAPPHON-527-custodian-record-v1'

class ReadbackCustodian527(Custodian526):
    def handle(self, req, uid):
        if req.get('op') != 'record':return super().handle(req,uid)
        if uid!=PIN_UID:raise Hold('custodian record unauthorized')
        seq,nonce=req.get('sequence'),req.get('nonce')
        if type(seq) is not int or seq<1 or not isinstance(nonce,str) or len(nonce)!=64:
            raise Hold('invalid readback challenge')
        self.audit()
        row=self.db.execute('SELECT acknowledgment FROM retained WHERE sequence=?',(seq,)).fetchone()
        if not row:raise Hold('original custodian ack missing')
        cert=json.loads(row[0]);verify_cert(cert,public(self.key),cert['body'])
        return {'receipt':cert,'challenge':certified(self.key,{
            'protocol':RECORD,'sequence':seq,'nonce':nonce,'receipt_digest':digest(cert)})}

class RemoteLedger527:
    def __init__(self, home, custodian_public):
        self.home=Path(home);self.key=keyread(self.home/'key');self.custodian_public=custodian_public
        self.db=dbopen(self.home/'remote.sqlite')
        self.db.execute('CREATE TABLE IF NOT EXISTS records (sequence INTEGER PRIMARY KEY,previous TEXT NOT NULL,tip TEXT NOT NULL,token TEXT NOT NULL UNIQUE,original_digest TEXT NOT NULL,original TEXT NOT NULL,ack TEXT NOT NULL)')
        self.audit()

    def audit(self):
        n,tip=0,ZERO
        for seq,prev,val,token,od,raw,rawack in self.db.execute('SELECT sequence,previous,tip,token,original_digest,original,ack FROM records ORDER BY sequence'):
            try:r=json.loads(raw);a=json.loads(rawack)
            except (ValueError,TypeError) as exc:raise Hold('corrupt external ledger') from exc
            b={'protocol':CUSTODIAN_ANCHOR,'sequence':seq,'previous':prev,'tip':val,'token':token,'historical_digest':r.get('body',{}).get('historical_digest')}
            verify_cert(r,self.custodian_public,b)
            if digest(r)!=od or seq!=n+1 or prev!=tip:raise Hold('external historical ancestry mismatch')
            verify_cert(a,public(self.key),{'protocol':ANCHOR,'sequence':seq,'previous':prev,'tip':val,'token':token,'original_digest':od})
            n,tip=seq,val
        return n,tip

    def handle(self,req,uid):
        if uid!=PIN_UID:raise Hold('external caller unauthorized')
        if req.get('op')=='tip':
            nonce=req.get('nonce')
            if not isinstance(nonce,str) or len(nonce)!=64:raise Hold('external invalid nonce')
            n,tip=self.audit()
            return certified(self.key,{'protocol':TIP,'sequence':n,'tip':tip,'nonce':nonce})
        if req.get('op')!='retain':raise Hold('external op unsupported')
        original=req.get('receipt')
        if not isinstance(original,dict) or not isinstance(original.get('body'),dict):raise Hold('missing custodian original')
        b=original['body'];verify_cert(original,self.custodian_public,b)
        if b.get('protocol')!=CUSTODIAN_ANCHOR or type(b.get('sequence')) is not int:raise Hold('wrong custodian certificate')
        self.db.execute('BEGIN IMMEDIATE')
        try:
            n,tip=self.audit();d=digest(original)
            old=self.db.execute('SELECT original_digest,ack FROM records WHERE token=?',(b.get('token'),)).fetchone()
            if old:
                if old[0]!=d:raise Hold('external conflicting replay')
                self.db.execute('COMMIT');return json.loads(old[1])
            if b['sequence']!=n+1 or b['previous']!=tip:raise Hold('external predecessor mismatch')
            a=certified(self.key,{'protocol':ANCHOR,'sequence':b['sequence'],'previous':tip,'tip':b['tip'],'token':b['token'],'original_digest':d})
            self.db.execute('INSERT INTO records VALUES(?,?,?,?,?,?,?)',(b['sequence'],tip,b['tip'],b['token'],d,canonical(original).decode(),canonical(a).decode()))
            self.db.execute('COMMIT');return a
        except BaseException:
            if self.db.in_transaction:self.db.execute('ROLLBACK')
            raise

class ExternalClient527:
    def __init__(self,socket_path,public_key):self.socket_path=socket_path;self.public_key=public_key
    def tip(self):
        nonce=secrets.token_hex(32);out=response(self.socket_path,{'op':'tip','nonce':nonce})
        if not isinstance(out,dict) or not isinstance(out.get('body'),dict):raise Hold('missing external tip')
        b=out['body'];verify_cert(out,self.public_key,b)
        if b.get('protocol')!=TIP or b.get('nonce')!=nonce or type(b.get('sequence')) is not int or not isinstance(b.get('tip'),str):raise Hold('external tip replay')
        return b['sequence'],b['tip']
    def retain(self,original):
        out=response(self.socket_path,{'op':'retain','receipt':original})
        b=out.get('body',{}) if isinstance(out,dict) else {}
        verify_cert(out,self.public_key,b)
        r=original['body']
        if b != {'protocol':ANCHOR,'sequence':r['sequence'],'previous':r['previous'],'tip':r['tip'],'token':r['token'],'original_digest':digest(original)}:
            raise Hold('external ack substitution')
        return out

class ExternalPin527(CustodiedPin526):
    def __init__(self,home,config):
        super().__init__(home,config)
        self.external=ExternalClient527(config['remote_socket'],config['remote_public'])
        self.custodian_public=config['custodian_public']
        self.custodian_socket=config['custodian_socket']
    def custodian_record(self,seq):
        nonce=secrets.token_hex(32)
        out=response(self.custodian_socket,{'op':'record','nonce':nonce,'sequence':seq})
        if not isinstance(out,dict) or not isinstance(out.get('receipt'),dict):raise Hold('missing custodian original')
        original=out['receipt'];challenge=out.get('challenge')
        if not isinstance(challenge,dict) or not isinstance(challenge.get('body'),dict):raise Hold('missing custodian challenge')
        verify_cert(original,self.custodian_public,original['body'])
        verify_cert(challenge,self.custodian_public,challenge['body'])
        if challenge['body']!={'protocol':RECORD,'nonce':nonce,'sequence':seq,'receipt_digest':digest(original)}:raise Hold('stale custodian readback')
        if original['body'].get('sequence')!=seq:raise Hold('custodian sequence mismatch')
        return original
    def reconcile(self,recovery=False):
        n,tip=super().reconcile(recovery=recovery)
        en,et=self.external.tip()
        if (n,tip)==(en,et):return n,tip
        if recovery and n==en+1:
            original=self.custodian_record(n)
            if original['body']['previous']!=et or original['body']['tip']!=tip:raise Hold('external predecessor mismatch')
            self.external.retain(original)
            if self.external.tip()==(n,tip):return n,tip
        raise Hold('external historical tip mismatch: HOLD')
    def handle(self,req,uid):
        if uid!=HIGH_UID:raise Hold('unauthorized pin peer')
        op=req.get('op')
        if op=='tip':
            self.reconcile()
            return PinService523.handle(self,req,uid)
        if op=='recover':
            self.reconcile(recovery=True)
            return {'recovered':True}
        if op=='pin':
            self.reconcile(recovery=True)
            ack=PinService523.handle(self,req,uid)
            checkpoint=self.checkpoint.anchor(ack)
            historical=self.historical.anchor(checkpoint)
            custodian=self.custodian.retain(historical)
            self.external.retain(custodian)
            self.reconcile()
            return ack
        raise Hold('unsupported operation')

def serve_external527(home,custodian_public):
    os.setgroups([]);os.setgid(REMOTE_UID);os.setuid(REMOTE_UID)
    service=RemoteLedger527(home,custodian_public);serve(Path(home)/'socket',service.handle,{PIN_UID})
def serve_custodian527(home,historical_public):
    os.setgroups([]);os.setgid(CUSTODIAN_UID);os.setuid(CUSTODIAN_UID)
    service=ReadbackCustodian527(home,historical_public);serve(Path(home)/'socket',service.handle,{PIN_UID})
def serve_pin527(home,config):
    os.setgroups([]);os.setgid(PIN_UID);os.setuid(PIN_UID)
    service=ExternalPin527(home,config);serve(Path(home)/'socket',service.handle,{HIGH_UID})