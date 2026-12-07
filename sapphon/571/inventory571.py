"""SAPPHON-571: signed consumed-nonce inventory in one SQLite commit.

The inventory is co-located with consumed nonce and original receipt. An externally
retained pin can detect total database replacement; independent custody is unproven.
"""
import json, sqlite3
from contextlib import closing
from succession492 import Hold,canonical,certified,digest,verify
from atomic570 import AtomicCustodian570
from remote559 import PROTO
from live566 import FLOOR_PROTO
from detached557 import PROTOCOL as DETACHED_PROTO
from recovery569 import RECOVERY_PROTO

INV_PROTO='SAPPHON-571-consumed-nonce-inventory-v1'
ZERO='0'*64

class InventoryCustodian571(AtomicCustodian570):
    def __init__(self,*args,**kwargs):
        super().__init__(*args,**kwargs)
        with self.operator._db() as db:
            db.execute('''CREATE TABLE IF NOT EXISTS consumed_inventory (
                ordinal INTEGER PRIMARY KEY, nonce TEXT UNIQUE NOT NULL,
                certificate BLOB NOT NULL, tip TEXT UNIQUE NOT NULL)''')
            db.commit()
        self.audit_inventory()

    def _inventory_in_tx(self,db):
        rows=db.execute('SELECT ordinal,nonce,certificate,tip FROM consumed_inventory ORDER BY ordinal').fetchall()
        state_tip=ZERO
        by_nonce={}
        for i,(ordinal,n,raw,tip) in enumerate(rows,1):
            try: cert=json.loads(raw)
            except (TypeError,ValueError) as e:raise Hold('inventory certificate unreadable') from e
            body=cert.get('body',{}) if isinstance(cert,dict) else {}
            if (canonical(cert)!=raw or ordinal!=i or body.get('ordinal')!=i or
                body.get('nonce')!=n or body.get('previous')!=state_tip or
                body.get('protocol')!=INV_PROTO or body.get('enrollment_pin')!=self.pin or
                body.get('floor_tip')!=self.floor_tip or digest(cert)!=tip or
                not verify(self.body['operator_public'],body,cert.get('signature',''))):
                raise Hold('signed inventory ancestry mismatch')
            by_nonce[n]=body
            state_tip=tip
        consumed=db.execute('SELECT nonce,response FROM consumed ORDER BY rowid').fetchall()
        originals=db.execute('SELECT nonce,request_digest,response,response_digest FROM originals ORDER BY rowid').fetchall()
        if (len(rows)!=len(consumed) or len(rows)!=len(originals) or
            [n for _,n,_,_ in rows]!=[n for n,_ in consumed] or
            [n for _,n,_,_ in rows]!=[n for n,*_ in originals]):
            raise Hold('inventory and consumed receipt counts diverge')
        for (n,hraw),(n2,qd,raw,rh) in zip(consumed,originals):
            if n!=n2:raise Hold('inventory nonce mismatch')
            b=by_nonce[n]
            try:h=json.loads(hraw);rec=json.loads(raw)
            except (TypeError,ValueError) as e:raise Hold('inventory receipt unreadable') from e
            if (canonical(h).decode()!=hraw or canonical(rec)!=raw or
                digest(rec)!=rh or b.get('request_digest')!=qd or
                b.get('response_digest')!=rh or b.get('consumed_digest')!=digest(h)):
                raise Hold('inventory receipt binding mismatch')
        return {'ordinal':len(rows),'tip':state_tip,'certificates':[json.loads(r[2]) for r in rows]}

    def audit_inventory(self):
        try:
            with self.operator._db() as db:return self._inventory_in_tx(db)
        except sqlite3.DatabaseError as e:raise Hold('inventory database unavailable') from e

    def respond(self,request):
        body=request.get('body',{}) if isinstance(request,dict) else {}
        if isinstance(body,dict) and body.get('protocol')==RECOVERY_PROTO:
            self.audit_inventory()
        return super().respond(request)

    def issue_atomic(self,request,*,before_original=None,before_inventory=None):
        # The original SAPPHON-570 validation and signature format are retained.
        b=request.get('body',{}) if isinstance(request,dict) else {}
        nonce=b.get('nonce') if isinstance(b,dict) else None
        if (not isinstance(b,dict) or set(b)!={'protocol','nonce','pin','historical_tip'} or
            not isinstance(request,dict) or set(request)!={'body','signature','inner'} or
            b.get('protocol')!=PROTO or not isinstance(nonce,str) or len(nonce)!=64 or
            any(c not in '0123456789abcdef' for c in nonce) or
            b.get('pin')!=self.pin or b.get('historical_tip')!=self.body['original_tip'] or
            not verify(self.body['origin_public'],b,request.get('signature',''))):
            raise Hold('unrecognized signed challenge')
        inner=request['inner'];ib=inner.get('body',{}) if isinstance(inner,dict) else {}
        if (not isinstance(ib,dict) or ib.get('protocol')!=DETACHED_PROTO or
            ib.get('nonce')!=nonce or ib.get('expected_tip')!=self.body['original_tip'] or
            not verify(self.body['origin_public'],ib,inner.get('signature',''))):
            raise Hold('inner challenge mismatch')
        self.enrollment.read();self.floor.verify_exact(self.floor_tip,self.reconciler)
        self.audit_atomic();self.audit_inventory()
        try:
            with self.operator._db() as db:
                db.execute('BEGIN IMMEDIATE')
                try:
                    state=self._inventory_in_tx(db)
                    row=db.execute('SELECT certificate FROM floor WHERE id=1').fetchone()
                    if row is None:raise Hold('original historical floor absent')
                    if db.execute('SELECT 1 FROM consumed WHERE nonce=?',(nonce,)).fetchone():
                        raise Hold('nonce consumed already')
                    original=json.loads(row[0]);floorcert=self.floor.verify_exact(self.floor_tip,self.reconciler)
                    h=certified(self.operator_private,{'protocol':DETACHED_PROTO,'nonce':nonce,
                        'escrow_tip':self.body['original_tip'],'original_certificate':original})
                    db.execute('INSERT INTO consumed VALUES (?,?)',(nonce,canonical(h).decode()))
                    if before_original is not None:before_original()
                    historical=certified(self.operator_private,{'protocol':PROTO,'nonce':nonce,
                        'request_digest':digest(request),'enrollment_digest':self.pin,
                        'historical_tip':self.body['original_tip'],
                        'original_certificate':original,'receipt_digest':digest(h)})
                    result=certified(self.operator_private,{'protocol':FLOOR_PROTO,
                        'nonce':nonce,'request_digest':digest(request),'historical_receipt':historical,
                        'enrollment_pin':self.pin,'floor_tip':self.floor_tip,'floor_certificate':floorcert})
                    raw=canonical(result)
                    db.execute('INSERT INTO originals VALUES (?,?,?,?)',
                        (nonce,digest(request),raw,digest(result)))
                    if before_inventory is not None:before_inventory()
                    inv=certified(self.operator_private,{'protocol':INV_PROTO,
                        'ordinal':state['ordinal']+1,'previous':state['tip'],
                        'nonce':nonce,'enrollment_pin':self.pin,'floor_tip':self.floor_tip,
                        'request_digest':digest(request),'response_digest':digest(result),
                        'consumed_digest':digest(h)})
                    db.execute('INSERT INTO consumed_inventory VALUES (?,?,?,?)',
                        (state['ordinal']+1,nonce,canonical(inv),digest(inv)))
                    db.execute('COMMIT')
                except BaseException:
                    if db.in_transaction:db.execute('ROLLBACK')
                    raise
        except sqlite3.DatabaseError as e:raise Hold('atomic inventory SQL failed') from e
        self.audit_atomic();self.audit_inventory()
        return result

class PinnedInventory571:
    """An externally supplied immutable pin, NOT co-located with the custodian DB."""
    def __init__(self,operator_public,enrollment_pin,floor_tip,ordinal,tip):
        if type(ordinal) is not int or ordinal<1 or not isinstance(tip,str) or len(tip)!=64:
            raise Hold('historical inventory pin required')
        self.pk=operator_public;self.enrollment=enrollment_pin;self.floor=floor_tip
        self.ordinal=ordinal;self.tip=tip
    def verify(self,report):
        if (not isinstance(report,dict) or report.get('ordinal')!=self.ordinal or
            report.get('tip')!=self.tip or not isinstance(report.get('certificates'),list) or
            len(report['certificates'])!=self.ordinal):raise Hold('inventory pin mismatch')
        previous=ZERO
        for i,cert in enumerate(report['certificates'],1):
            b=cert.get('body',{}) if isinstance(cert,dict) else {}
            if (b.get('protocol')!=INV_PROTO or b.get('ordinal')!=i or
                b.get('previous')!=previous or b.get('enrollment_pin')!=self.enrollment or
                b.get('floor_tip')!=self.floor or
                not verify(self.pk,b,cert.get('signature',''))):
                raise Hold('inventory certificate invalid')
            previous=digest(cert)
        if previous!=self.tip:raise Hold('inventory chain wrong tip')
        return True