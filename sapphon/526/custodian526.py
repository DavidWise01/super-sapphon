"""SAPPHON-526: separate-UID historical custodian, NOT independent administration.

The custodian accepts only originally signed SAPPHON-525 historical receipts,
retains their sequence and digest in a new SQLite ledger, and supplies
fresh nonce-bound tips. All four local ledgers remain vulnerable to shared-root
rollback. A remote authority with independent administration is NOT implemented.
"""
import json, os, secrets
from pathlib import Path
from succession492 import ZERO, Hold, certified, canonical, digest, public
from protected508 import verify_cert
from protected519 import dbopen, keyread, serve, response
from protected523 import HIGH_UID, PIN_UID, PinService523
from external525 import (HistoricalWitness525, HistoricalPin525, EXTERNAL_ANCHOR,
                         EXTERNAL_UID, serve_checkpoint525)

CUSTODIAN_UID = 65525
ANCHOR = 'SAPPHON-526-custodian-ack-v1'
TIP = 'SAPPHON-526-custodian-tip-v1'
RECORD = 'SAPPHON-526-historical-record-readback-v1'

class HistoricalRecords526(HistoricalWitness525):
    def handle(self, req, uid):
        if req.get('op') != 'record': return super().handle(req, uid)
        if uid != PIN_UID: raise Hold('historical readback unauthorized')
        seq, nonce = req.get('sequence'), req.get('nonce')
        if type(seq) is not int or seq < 1 or not isinstance(nonce, str) or len(nonce) != 64:
            raise Hold('bad historical readback challenge')
        self.audit()
        row=self.db.execute('SELECT receipt FROM history WHERE sequence=?',(seq,)).fetchone()
        if not row: raise Hold('missing original historical receipt')
        original=json.loads(row[0]);verify_cert(original,public(self.key),original['body'])
        return {'receipt':original,'challenge':certified(self.key,{
            'protocol':RECORD,'nonce':nonce,'sequence':seq,'receipt_digest':digest(original)})}

class Custodian526:
    def __init__(self, home, historical_public):
        self.home=Path(home);self.key=keyread(self.home/'key')
        self.historical_public=historical_public
        self.db=dbopen(self.home/'custodian.sqlite')
        self.db.execute('CREATE TABLE IF NOT EXISTS retained (sequence INTEGER PRIMARY KEY, previous TEXT NOT NULL, tip TEXT NOT NULL, token TEXT NOT NULL UNIQUE, historical_digest TEXT NOT NULL, original TEXT NOT NULL, acknowledgment TEXT NOT NULL)')
        self.audit()

    def audit(self):
        seq,tip=0,ZERO
        for n,previous,value,token,hd,original,ack in self.db.execute('SELECT sequence,previous,tip,token,historical_digest,original,acknowledgment FROM retained ORDER BY sequence'):
            try:r=json.loads(original);a=json.loads(ack)
            except (ValueError,TypeError) as exc:raise Hold('corrupt custodian record') from exc
            body={'protocol':EXTERNAL_ANCHOR,'sequence':n,'previous':previous,'tip':value,'token':token,
                  'checkpoint_digest':r.get('body',{}).get('checkpoint_digest'),
                  'pin_digest':r.get('body',{}).get('pin_digest')}
            verify_cert(r,self.historical_public,body)
            if hd!=digest(r):raise Hold('historical receipt changed')
            verify_cert(a,public(self.key),{'protocol':ANCHOR,'sequence':n,'previous':previous,'tip':value,
                                           'token':token,'historical_digest':hd})
            if n != seq+1 or previous != tip: raise Hold('custodian history fork')
            seq,tip=n,value
        return seq,tip

    def handle(self,req,uid):
        if uid!=PIN_UID:raise Hold('custodian caller unauthorized')
        if req.get('op')=='tip':
            nonce=req.get('nonce')
            if not isinstance(nonce,str) or len(nonce)!=64:raise Hold('invalid custodian nonce')
            n,tip=self.audit()
            return certified(self.key,{'protocol':TIP,'nonce':nonce,'sequence':n,'tip':tip})
        if req.get('op')!='retain':raise Hold('invalid custodian operation')
        original=req.get('receipt')
        if not isinstance(original,dict) or not isinstance(original.get('body'),dict):raise Hold('missing original receipt')
        b=original['body'];verify_cert(original,self.historical_public,b)
        if b.get('protocol')!=EXTERNAL_ANCHOR or type(b.get('sequence')) is not int:raise Hold('wrong receipt type')
        self.db.execute('BEGIN IMMEDIATE')
        try:
            n,tip=self.audit(); hd=digest(original)
            old=self.db.execute('SELECT historical_digest,acknowledgment FROM retained WHERE token=?',(b.get('token'),)).fetchone()
            if old:
                if old[0]!=hd:raise Hold('conflicting custodian receipt')
                self.db.execute('COMMIT');return json.loads(old[1])
            if b['sequence']!=n+1 or b['previous']!=tip:raise Hold('historical predecessor differs')
            ack=certified(self.key,{'protocol':ANCHOR,'sequence':b['sequence'],'previous':tip,'tip':b['tip'],'token':b['token'],'historical_digest':hd})
            self.db.execute('INSERT INTO retained VALUES(?,?,?,?,?,?,?)',(
                b['sequence'],tip,b['tip'],b['token'],hd,canonical(original).decode(),canonical(ack).decode()))
            self.db.execute('COMMIT');return ack
        except BaseException:
            if self.db.in_transaction:self.db.execute('ROLLBACK')
            raise

class RemoteCustodian526:
    def __init__(self,socket_path,public_key):self.socket_path=socket_path;self.public_key=public_key
    def tip(self):
        nonce=secrets.token_hex(32)
        out=response(self.socket_path,{'op':'tip','nonce':nonce})
        if not isinstance(out,dict) or not isinstance(out.get('body'),dict):raise Hold('missing external tip')
        b=out['body'];verify_cert(out,self.public_key,b)
        if b.get('protocol')!=TIP or b.get('nonce')!=nonce or type(b.get('sequence')) is not int or not isinstance(b.get('tip'),str):raise Hold('stale external custodian tip')
        return b['sequence'],b['tip']
    def retain(self, original):
        out=response(self.socket_path,{'op':'retain','receipt':original})
        b=out.get('body',{}) if isinstance(out,dict) else {}
        verify_cert(out,self.public_key,b)
        r=original['body']
        if b != {'protocol':ANCHOR,'sequence':r['sequence'],'previous':r['previous'],'tip':r['tip'],'token':r['token'],'historical_digest':digest(original)}:
            raise Hold('custodian acknowledgment mismatch')
        return out

class CustodiedPin526(HistoricalPin525):
    def __init__(self,home,config):
        super().__init__(home,config['highwater_public'],config['checkpoint_socket'],config['checkpoint_public'],config['historical_socket'],config['historical_public'])
        self.custodian=RemoteCustodian526(config['custodian_socket'],config['custodian_public'])
        self.historical_public=config['historical_public']
        self.historical_socket=config['historical_socket']

    def historical_record(self,seq):
        nonce=secrets.token_hex(32)
        out=response(self.historical_socket,{'op':'record','nonce':nonce,'sequence':seq})
        if not isinstance(out,dict) or not isinstance(out.get('receipt'),dict):raise Hold('missing historical original')
        original=out['receipt'];challenge=out.get('challenge')
        if not isinstance(challenge,dict) or not isinstance(challenge.get('body'),dict):raise Hold('missing historical challenge')
        verify_cert(original,self.historical_public,original.get('body'))
        verify_cert(challenge,self.historical_public,challenge['body'])
        if challenge['body'] != {'protocol':RECORD,'nonce':nonce,'sequence':seq,'receipt_digest':digest(original)}:raise Hold('replayed historical acquisition')
        if original['body'].get('sequence')!=seq:raise Hold('historical sequence substitution')
        return original

    def reconcile(self,recovery=False):
        seq,tip=super().reconcile(recovery=recovery)
        cseq,ctip=self.custodian.tip()
        if (seq,tip)==(cseq,ctip):return seq,tip
        if recovery and seq==cseq+1:
            original=self.historical_record(seq)
            if original['body']['previous']!=ctip or original['body']['tip']!=tip:raise Hold('custodian predecessor mismatch')
            self.custodian.retain(original)
            if self.custodian.tip()==(seq,tip):return seq,tip
        raise Hold('independent custodian tip mismatch: HOLD')

    def handle(self,req,uid):
        if uid!=HIGH_UID:raise Hold('unauthorized highwater peer')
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
            cp=self.checkpoint.anchor(ack)
            historical=self.historical.anchor(cp)
            self.custodian.retain(historical)
            self.reconcile()
            return ack
        raise Hold('unsupported pin operation')

def serve_historical526(home,checkpoint_public):
    os.setgroups([]);os.setgid(EXTERNAL_UID);os.setuid(EXTERNAL_UID)
    service=HistoricalRecords526(home,checkpoint_public)
    serve(Path(home)/'socket',service.handle,{PIN_UID})

def serve_custodian526(home,historical_public):
    os.setgroups([]);os.setgid(CUSTODIAN_UID);os.setuid(CUSTODIAN_UID)
    service=Custodian526(home,historical_public)
    serve(Path(home)/'socket',service.handle,{PIN_UID})

def serve_pin526(home,config):
    os.setgroups([]);os.setgid(PIN_UID);os.setuid(PIN_UID)
    service=CustodiedPin526(home,config)
    serve(Path(home)/'socket',service.handle,{HIGH_UID})