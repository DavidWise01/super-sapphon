"""SAPPHON-525: externally retained checkpoint *interface* and guarded pin admission.

This is a local separate-UID witness emulator. The same host's root can rewrite its
history and keys. Passing tests DOES NOT confer independent administrative custody.
"""
import json, os, secrets
from pathlib import Path
from succession492 import ZERO, Hold, canonical, digest, certified, public
from protected508 import verify_cert
from protected519 import dbopen, keyread, response, serve
from protected523 import HIGH_UID, PIN_UID, PinService523
from checkpoint524 import WitnessedPin524, Checkpoint524, ANCHOR

EXTERNAL_UID = 65524
EXTERNAL_ANCHOR = 'SAPPHON-525-separately-retained-checkpoint-v1'
EXTERNAL_TIP = 'SAPPHON-525-signed-historical-tip-v1'

class HistoricalWitness525:
    def __init__(self, home, checkpoint_public):
        self.home = Path(home)
        self.key = keyread(self.home/'key')
        self.checkpoint_public = checkpoint_public
        self.db = dbopen(self.home/'external.sqlite')
        self.db.execute('CREATE TABLE IF NOT EXISTS history (sequence INTEGER PRIMARY KEY, previous TEXT NOT NULL, tip TEXT NOT NULL, token TEXT NOT NULL UNIQUE, checkpoint_digest TEXT NOT NULL, pin_digest TEXT NOT NULL, checkpoint TEXT NOT NULL, receipt TEXT NOT NULL)')
        self.audit()

    def audit(self):
        seq, tip = 0, ZERO
        for n, old, value, token, cd, pd, raw_checkpoint, raw_receipt in self.db.execute('SELECT sequence,previous,tip,token,checkpoint_digest,pin_digest,checkpoint,receipt FROM history ORDER BY sequence'):
            try:
                checkpoint, receipt = json.loads(raw_checkpoint), json.loads(raw_receipt)
            except (ValueError, TypeError) as e: raise Hold('corrupt historical checkpoint') from e
            if not isinstance(checkpoint, dict) or not isinstance(checkpoint.get('body'), dict): raise Hold('missing checkpoint body')
            cb = checkpoint['body']
            verify_cert(checkpoint, self.checkpoint_public, cb)
            if cb != {'protocol':ANCHOR,'sequence':n,'previous':old,'tip':value,'token':token,'pin_digest':pd}: raise Hold('checkpoint body substitution')
            if digest(checkpoint) != cd: raise Hold('checkpoint digest substitution')
            verify_cert(receipt, public(self.key), {'protocol':EXTERNAL_ANCHOR,'sequence':n,'previous':old,'tip':value,'token':token,'checkpoint_digest':cd,'pin_digest':pd})
            if n != seq+1 or old != tip: raise Hold('historical witness fork')
            seq, tip = n, value
        return seq, tip

    def handle(self, req, uid):
        if uid != PIN_UID: raise Hold('historical witness denies unenrolled caller')
        op=req.get('op')
        if op == 'tip':
            nonce=req.get('nonce')
            if not isinstance(nonce,str) or len(nonce)!=64: raise Hold('invalid challenge nonce')
            seq, tip = self.audit()
            return certified(self.key, {'protocol':EXTERNAL_TIP,'nonce':nonce,'sequence':seq,'tip':tip})
        if op != 'anchor': raise Hold('unsupported historical witness operation')
        checkpoint=req.get('checkpoint')
        if not isinstance(checkpoint,dict) or not isinstance(checkpoint.get('body'),dict): raise Hold('checkpoint certificate missing')
        cb=checkpoint['body'];verify_cert(checkpoint,self.checkpoint_public,cb)
        if cb.get('protocol')!=ANCHOR:raise Hold('wrong checkpoint protocol')
        self.db.execute('BEGIN IMMEDIATE')
        try:
            seq, tip = self.audit()
            prior=self.db.execute('SELECT receipt,checkpoint_digest FROM history WHERE token=?',(cb.get('token'),)).fetchone()
            if prior:
                if prior[1]!=digest(checkpoint):raise Hold('conflicting historical checkpoint')
                self.db.execute('COMMIT');return json.loads(prior[0])
            if cb.get('sequence')!=seq+1 or cb.get('previous')!=tip:raise Hold('stale or divergent historical checkpoint')
            cd=digest(checkpoint)
            receipt=certified(self.key,{'protocol':EXTERNAL_ANCHOR,'sequence':seq+1,'previous':tip,'tip':cb['tip'],'token':cb['token'],'checkpoint_digest':cd,'pin_digest':cb['pin_digest']})
            self.db.execute('INSERT INTO history VALUES(?,?,?,?,?,?,?,?)',(seq+1,tip,cb['tip'],cb['token'],cd,cb['pin_digest'],canonical(checkpoint).decode(),canonical(receipt).decode()))
            self.db.execute('COMMIT')
            return receipt
        except BaseException:
            if self.db.in_transaction:self.db.execute('ROLLBACK')
            raise

RECORD = 'SAPPHON-525-checkpoint-record-readback-v1'

class CheckpointRecords525(Checkpoint524):
    def handle(self, req, uid):
        if req.get('op')!='record':return super().handle(req,uid)
        if uid!=PIN_UID:raise Hold('unauthorized checkpoint readback')
        nonce=req.get('nonce');seq=req.get('sequence')
        if not isinstance(nonce,str) or len(nonce)!=64 or type(seq)!=int or seq<1:raise Hold('invalid checkpoint readback challenge')
        self.audit()
        row=self.db.execute('SELECT receipt FROM checkpoints WHERE sequence=?',(seq,)).fetchone()
        if not row:raise Hold('missing original checkpoint receipt')
        cert=json.loads(row[0])
        verify_cert(cert,public(self.key),cert['body'])
        return {'certificate':cert,'challenge':certified(self.key,{'protocol':RECORD,'nonce':nonce,'sequence':seq,'checkpoint_digest':digest(cert)})}

def serve_checkpoint525(home,pin_public):
    from checkpoint524 import WITNESS_UID
    os.setgroups([]);os.setgid(WITNESS_UID);os.setuid(WITNESS_UID)
    service=CheckpointRecords525(home,pin_public)
    serve(Path(home)/'socket',service.handle,{PIN_UID})

class RemoteHistorical525:
    def __init__(self, socket_path, witness_public):
        self.socket_path=socket_path
        self.witness_public=witness_public

    def tip(self):
        nonce=secrets.token_hex(32)
        receipt=response(self.socket_path, {'op':'tip','nonce':nonce})
        if not isinstance(receipt,dict) or not isinstance(receipt.get('body'),dict):raise Hold('missing historical tip')
        body=receipt['body'];verify_cert(receipt,self.witness_public,body)
        if body.get('protocol')!=EXTERNAL_TIP or body.get('nonce')!=nonce:raise Hold('invalid historical tip challenge')
        seq, tip=body.get('sequence'),body.get('tip')
        if type(seq)!=int or seq<0 or not isinstance(tip,str):raise Hold('invalid historical tip structure')
        return seq,tip

    def anchor(self, checkpoint):
        result=response(self.socket_path, {'op':'anchor','checkpoint':checkpoint})
        if not isinstance(result,dict) or not isinstance(result.get('body'),dict):raise Hold('missing historical anchor')
        body=result['body'];verify_cert(result,self.witness_public,body)
        cb=checkpoint['body']
        if body != {'protocol':EXTERNAL_ANCHOR,'sequence':cb['sequence'],'previous':cb['previous'],'tip':cb['tip'],'token':cb['token'],'checkpoint_digest':digest(checkpoint),'pin_digest':cb['pin_digest']}:
            raise Hold('historical witness signed different checkpoint')
        return result

class HistoricalPin525(WitnessedPin524):
    def __init__(self, home, highwater_public, checkpoint_socket, checkpoint_public, historical_socket, historical_public):
        super().__init__(home, highwater_public, checkpoint_socket, checkpoint_public)
        self.historical=RemoteHistorical525(historical_socket,historical_public)

    def reconcile(self, recovery=False):
        # Reconcile original pin and local checkpoint first.
        local_seq,local_tip=super().reconcile(recovery=recovery)
        external_seq,external_tip=self.historical.tip()
        if (local_seq,local_tip)==(external_seq,external_tip):return local_seq,local_tip
        if recovery and local_seq==external_seq+1:
            row=self.engine.db.execute('SELECT ack,previous FROM pins WHERE sequence=?',(local_seq,)).fetchone()
            if not row or row[1]!=external_tip:raise Hold('retained historical predecessor divergence')
            ack=json.loads(row[0])
            # A single-entry crash window can finish only the originally signed
            # local checkpoint of that same pin acknowledgment.
            crow=self.checkpoint_record(local_seq)
            if crow['body'].get('pin_digest')!=digest(ack):raise Hold('checkpoint does not bind original pin')
            self.historical.anchor(crow)
            if self.historical.tip()==(local_seq,local_tip):return local_seq,local_tip
        raise Hold('historical witness and local pin diverge: HOLD')

    def checkpoint_record(self,seq):
        nonce=secrets.token_hex(32)
        cp=response(self.checkpoint.socket_path,{'op':'record','sequence':seq,'nonce':nonce})
        if not isinstance(cp,dict) or not isinstance(cp.get('certificate'),dict) or not isinstance(cp.get('challenge'),dict):
            raise Hold('missing checkpoint record')
        challenge=cp['challenge']
        verify_cert(challenge,self.checkpoint.checkpoint_public,challenge.get('body'))
        cert=cp['certificate']
        verify_cert(cert,self.checkpoint.checkpoint_public,cert.get('body'))
        if challenge['body'] != {'protocol':RECORD,'nonce':nonce,'sequence':seq,'checkpoint_digest':digest(cert)}:
            raise Hold('stale checkpoint record response')
        if cert['body'].get('protocol')!=ANCHOR or cert['body'].get('sequence')!=seq:
            raise Hold('incorrect checkpoint record')
        return cert

    def handle(self,req,uid):
        if uid!=HIGH_UID:raise Hold('unauthorized pin caller')
        op=req.get('op')
        if op=='tip':
            self.reconcile()
            return PinService523.handle(self,req,uid)
        if op=='recover':
            self.reconcile(recovery=True)
            return {'recovered':True}
        if op=='pin':
            self.reconcile(recovery=True)
            cert=PinService523.handle(self,req,uid)
            checkpoint=self.checkpoint.anchor(cert)
            self.historical.anchor(checkpoint)
            self.reconcile()
            return cert
        raise Hold('unsupported pin request')

def serve_historical525(home,checkpoint_public):
    os.setgroups([]);os.setgid(EXTERNAL_UID);os.setuid(EXTERNAL_UID)
    service=HistoricalWitness525(home,checkpoint_public)
    serve(Path(home)/'socket',service.handle,{PIN_UID})

def serve_pin525(home,config):
    os.setgroups([]);os.setgid(PIN_UID);os.setuid(PIN_UID)
    service=HistoricalPin525(home,config['highwater_public'],config['checkpoint_socket'],config['checkpoint_public'],config['historical_socket'],config['historical_public'])
    serve(Path(home)/'socket',service.handle,{HIGH_UID})
