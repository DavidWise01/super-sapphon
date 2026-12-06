"""SAPPHON-532 reference: custodian handoff with pinned predecessor and durable readback.

This is a single-administrator lab implementation. Provisioning on a distinct
host and independent credentials is a deployment requirement, not established
by execution of this code.
"""
import json
import secrets
import sqlite3
from pathlib import Path
from succession492 import Hold, ZERO, certified, digest, public
from protected508 import verify_cert
from anchor531 import verify_export

HANDOFF='SAPPHON-532-custodian-handoff-v1'
PROBE='SAPPHON-532-probe-v1'
RESPONSE='SAPPHON-532-response-v1'

def _signed(document,pk):
    body=document.get('body') if isinstance(document,dict) else None
    if not isinstance(body,dict):raise Hold('unsigned or missing document')
    verify_cert(document,pk,body)
    return body

def _hex(v):return isinstance(v,str) and len(v)==64 and all(c in '0123456789abcdef' for c in v)

class HandoffCustodian532:
    """Receiver must be provisioned with predecessor pins out of band."""
    def __init__(self,path,key,old_witness_public,origin_public,operator_public,remote_public,immutable_predecessor):
        if not _hex(immutable_predecessor):raise Hold('unprovisioned predecessor')
        self.key=key
        self.old=old_witness_public
        self.origin=origin_public
        self.operator=operator_public
        self.remote=remote_public
        self.predecessor=immutable_predecessor
        self.db=sqlite3.connect(str(path),timeout=10,isolation_level=None)
        self.db.execute('PRAGMA synchronous=FULL')
        self.db.execute('CREATE TABLE IF NOT EXISTS handoffs (ordinal INTEGER PRIMARY KEY, predecessor TEXT NOT NULL, receipt TEXT NOT NULL, tip TEXT NOT NULL)')
        self.audit()
    def audit(self):
        rows=self.db.execute('SELECT ordinal,predecessor,receipt,tip FROM handoffs ORDER BY ordinal').fetchall()
        prior=self.predecessor
        if len(rows)>1:raise Hold('multiple handoffs require successor protocol')
        for i,p,raw,tip in rows:
            try: cert=json.loads(raw)
            except (ValueError,TypeError):raise Hold('corrupt handoff')
            b=_signed(cert,public(self.key))
            if i!=1 or p!=prior or tip!=digest(cert) or set(b)!={'protocol','ordinal','predecessor','origin_public','old_witness_public','new_custodian_public','export_digest','nonce'} or b['protocol']!=HANDOFF or b['ordinal']!=1 or b['predecessor']!=prior or b['origin_public']!=self.origin or b['old_witness_public']!=self.old or b['new_custodian_public']!=public(self.key) or not _hex(b['export_digest']) or not _hex(b['nonce']):raise Hold('invalid persisted handoff')
            prior=tip
        return rows[-1][3] if rows else self.predecessor
    def adopt(self,export,nonce):
        if not _hex(nonce):raise Hold('invalid handoff nonce')
        verify_export(export,self.predecessor,self.old,self.origin,self.operator,self.remote)
        rows=self.db.execute('SELECT receipt FROM handoffs').fetchall()
        if rows:
            old=json.loads(rows[0][0]);body=_signed(old,public(self.key))
            if body['export_digest']!=digest(export) or body['nonce']!=nonce:raise Hold('conflicting handoff')
            return old
        body={'protocol':HANDOFF,'ordinal':1,'predecessor':self.predecessor,'origin_public':self.origin,'old_witness_public':self.old,'new_custodian_public':public(self.key),'export_digest':digest(export),'nonce':nonce}
        cert=certified(self.key,body)
        try:
            self.db.execute('BEGIN IMMEDIATE')
            self.db.execute('INSERT INTO handoffs VALUES (?,?,?,?)',(1,self.predecessor,json.dumps(cert,sort_keys=True),digest(cert)))
            self.db.execute('COMMIT')
        except BaseException:
            if self.db.in_transaction:self.db.execute('ROLLBACK')
            raise
        self.audit()
        return cert
    def respond(self,request):
        qb=_signed(request,self.origin)
        if set(qb)!={'protocol','nonce','expected_tip','origin_public'} or qb['protocol']!=PROBE or not _hex(qb['nonce']) or qb['origin_public']!=self.origin:raise Hold('invalid readback request')
        tip=self.audit()
        if tip==self.predecessor:raise Hold('handoff not enrolled')
        if qb['expected_tip']!=tip:raise Hold('expected retained tip changed')
        row=self.db.execute('SELECT receipt FROM handoffs WHERE ordinal=1').fetchone()
        cert=json.loads(row[0])
        return certified(self.key,{'protocol':RESPONSE,'nonce':qb['nonce'],'request_digest':digest(request),'tip':tip,'handoff':cert})
    def close(self):self.db.close()

def probe532(origin_key,expected_tip,nonce=None):
    nonce=nonce or secrets.token_hex(32)
    if not _hex(expected_tip) or not _hex(nonce):raise Hold('invalid probe inputs')
    return certified(origin_key,{'protocol':PROBE,'nonce':nonce,'expected_tip':expected_tip,'origin_public':public(origin_key)})

def verify532(request,response,expected_tip,pinned_new_public,pinned_old_public,pinned_origin_public,pinned_predecessor):
    qb=_signed(request,pinned_origin_public)
    rb=_signed(response,pinned_new_public)
    hb=_signed(rb.get('handoff'),pinned_new_public)
    if qb.get('protocol')!=PROBE or qb.get('origin_public')!=pinned_origin_public or not _hex(qb.get('nonce')) or qb.get('expected_tip')!=expected_tip:raise Hold('invalid original challenge')
    if set(rb)!={'protocol','nonce','request_digest','tip','handoff'} or rb['protocol']!=RESPONSE or rb['nonce']!=qb['nonce'] or rb['request_digest']!=digest(request) or rb['tip']!=expected_tip or digest(rb['handoff'])!=expected_tip:raise Hold('replayed or substituted custodian reply')
    if hb.get('predecessor')!=pinned_predecessor or hb.get('new_custodian_public')!=pinned_new_public or hb.get('old_witness_public')!=pinned_old_public or hb.get('origin_public')!=pinned_origin_public:raise Hold('handoff ancestry changed')
    return {'retained_tip':expected_tip,'predecessor':pinned_predecessor}
