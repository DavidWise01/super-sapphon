"""SAPPHON-570: local-transaction atomic nonce consumption and original receipt.

The same SQLite connection commits detached operator nonce, floor response and retained
original together. This is one host / one database only; no independent custody claim.
"""
import json
import sqlite3
from succession492 import Hold,canonical,certified,digest,verify
from remote559 import PROTO
from live566 import FLOOR_PROTO
from recovery569 import RecoverableCustodian569,RECOVERY_PROTO
from detached557 import PROTOCOL as DETACHED_PROTO

class AtomicCustodian570(RecoverableCustodian569):
    def __init__(self,*args,**kwargs):
        # Force original retention into the same physical SQLite database as the
        # detached operator's consumed nonce table. Ignore caller's separate path.
        kwargs['receipt_path']=args[3] if len(args)>3 else kwargs['history_database']
        super().__init__(*args,**kwargs)
        self.audit_atomic()

    def audit_atomic(self):
        self.operator.audit()
        with self.operator._db() as db:
            rows=db.execute('SELECT nonce,response FROM consumed ORDER BY nonce').fetchall()
            originals=db.execute('SELECT nonce,request_digest,response,response_digest FROM originals ORDER BY nonce').fetchall()
        if {n for n,_ in rows}!={n for n,*_ in originals}:
            raise Hold('atomic nonce/original inventory divergence')
        by_nonce={n:(q,raw,h) for n,q,raw,h in originals}
        for nonce,raw in rows:
            q,orig,rh=by_nonce[nonce]
            try: h=json.loads(raw);o=json.loads(orig)
            except (TypeError,ValueError) as e:raise Hold('atomic inventory unreadable') from e
            b=o.get('body',{});hist=b.get('historical_receipt',{})
            if (canonical(h).decode()!=raw or canonical(o)!=orig or
                digest(o)!=rh or b.get('nonce')!=nonce or b.get('request_digest')!=q or
                b.get('protocol')!=FLOOR_PROTO or b.get('floor_tip')!=self.floor_tip or
                b.get('enrollment_pin')!=self.pin or
                hist.get('body',{}).get('receipt_digest')!=digest(h) or
                not verify(self.body['operator_public'],hist.get('body',{}),hist.get('signature','')) or
                not verify(self.body['operator_public'],b,o.get('signature',''))):
                raise Hold('atomic receipt inventory corruption')
        return {'count':len(rows),'tip':digest([(n,digest(json.loads(raw))) for n,raw in rows])}

    def respond(self,request):
        b=request.get('body',{}) if isinstance(request,dict) else {}
        if isinstance(b,dict) and b.get('protocol')==RECOVERY_PROTO:
            self.audit_atomic()
            return super().respond(request)
        return self.issue_atomic(request)

    def issue_atomic(self,request,*,before_original=None):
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
        self.enrollment.read()
        self.floor.verify_exact(self.floor_tip,self.reconciler)
        self.audit_atomic()
        try:
            with self.operator._db() as db:
                db.execute('BEGIN IMMEDIATE')
                try:
                    row=db.execute('SELECT certificate FROM floor WHERE id=1').fetchone()
                    if row is None:raise Hold('original historical floor absent')
                    if db.execute('SELECT 1 FROM consumed WHERE nonce=?',(nonce,)).fetchone():
                        raise Hold('nonce consumed already')
                    original=json.loads(row[0]);certificate=self.floor.verify_exact(self.floor_tip,self.reconciler)
                    h=certified(self.operator_private,{'protocol':DETACHED_PROTO,'nonce':nonce,
                        'escrow_tip':self.body['original_tip'],'original_certificate':original})
                    db.execute('INSERT INTO consumed VALUES (?,?)',(nonce,canonical(h).decode()))
                    # Injection point after SQL insert but before durable COMMIT. A crash
                    # here must roll back *both* nonce and receipt together.
                    if before_original is not None:before_original()
                    historical=certified(self.operator_private,{'protocol':PROTO,'nonce':nonce,
                        'request_digest':digest(request),'enrollment_digest':self.pin,
                        'historical_tip':self.body['original_tip'],
                        'original_certificate':original,'receipt_digest':digest(h)})
                    result=certified(self.operator_private,{'protocol':FLOOR_PROTO,
                        'nonce':nonce,'request_digest':digest(request),'historical_receipt':historical,
                        'enrollment_pin':self.pin,'floor_tip':self.floor_tip,'floor_certificate':certificate})
                    raw=canonical(result)
                    db.execute('INSERT INTO originals VALUES (?,?,?,?)',
                        (nonce,digest(request),raw,digest(result)))
                    db.execute('COMMIT')
                except BaseException:
                    db.execute('ROLLBACK');raise
        except sqlite3.DatabaseError as e:raise Hold('atomic admission SQL failed') from e
        self.audit_atomic()
        return result
