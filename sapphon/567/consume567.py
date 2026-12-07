"""SAPPHON-567 durable client-side floor consumption reference.

This journal never claims distributed atomicity. An interrupted RESERVED request
remains held; no replay/repair is authorized. Historical verifier pins must be
supplied independently from the source being checked.
"""
import json, sqlite3
from contextlib import closing
from pathlib import Path
from succession492 import Hold, canonical, digest, verify
from live566 import FLOOR_PROTO

class FloorConsumption567:
    def __init__(self, path, operator_public, floor_tip, inventory_digest, enrollment_pin):
        self.path=Path(path); self.path.parent.mkdir(parents=True,exist_ok=True)
        self.pk=operator_public;self.tip=floor_tip;self.inventory=inventory_digest;self.enrollment=enrollment_pin
        with closing(self._open()) as db:
            db.execute('''CREATE TABLE IF NOT EXISTS consumption (
                nonce TEXT PRIMARY KEY, request_hash TEXT NOT NULL, floor_tip TEXT NOT NULL,
                inventory TEXT NOT NULL, enrollment TEXT NOT NULL, status TEXT NOT NULL,
                response BLOB, response_hash TEXT)''')
            db.commit()
    def _open(self):
        try:
            db=sqlite3.connect(self.path,timeout=5)
            db.execute('PRAGMA synchronous=FULL')
            return db
        except sqlite3.DatabaseError as e:raise Hold('consumption database unavailable') from e
    @staticmethod
    def _nonce(n):
        return isinstance(n,str) and len(n)==64 and all(x in '0123456789abcdef' for x in n)
    def _verify_response(self, nonce, response):
        b=response.get('body',{}) if isinstance(response,dict) else {}
        if (not isinstance(b,dict) or not verify(self.pk,b,response.get('signature',''))
            or b.get('protocol')!=FLOOR_PROTO or b.get('nonce')!=nonce
            or b.get('floor_tip')!=self.tip or b.get('enrollment_pin')!=self.enrollment
            or digest(b.get('floor_certificate'))!=self.tip):
            raise Hold('consumption response identity mismatch')
        floor=b['floor_certificate']; fb=floor.get('body',{})
        if (not verify(self.pk,fb,floor.get('signature',''))
            or fb.get('inventory_digest')!=self.inventory
            or fb.get('enrollment')!=self.enrollment):
            raise Hold('consumption inventory certificate mismatch')
        historic=b.get('historical_receipt',{});hb=historic.get('body',{}) if isinstance(historic,dict) else {}
        if (not verify(self.pk,hb,historic.get('signature','')) or hb.get('nonce')!=nonce
            or hb.get('request_digest')!=b.get('request_digest')):
            raise Hold('consumption historical receipt mismatch')
        return digest(response)
    def audit(self, expected_inventory_digest):
        if expected_inventory_digest is None:raise Hold('external inventory pin required')
        try:
            with closing(self._open()) as db:
                rows=db.execute('SELECT nonce,request_hash,floor_tip,inventory,enrollment,status,response,response_hash FROM consumption ORDER BY nonce').fetchall()
        except sqlite3.DatabaseError as e:raise Hold('consumption readback unavailable') from e
        output=[]
        for n,r,t,i,en,s,raw,rh in rows:
            if (not self._nonce(n) or not isinstance(r,str) or len(r)!=64
                or t!=self.tip or i!=self.inventory or en!=self.enrollment
                or s not in ('RESERVED','COMMITTED')):raise Hold('consumption ancestry mismatch')
            if s=='RESERVED':
                if raw is not None or rh is not None:raise Hold('reserved record altered')
            else:
                try:cert=json.loads(raw)
                except (ValueError,TypeError) as e:raise Hold('damaged consumed receipt') from e
                if canonical(cert)!=raw or self._verify_response(n,cert)!=rh:
                    raise Hold('consumed receipt altered')
                if r!=cert['body']['request_digest']:raise Hold('request/receipt mismatch')
            output.append((n,s,rh))
        inventory=digest(output)
        if inventory!=expected_inventory_digest:raise Hold('surviving consumption inventory mismatch')
        return {'count':len(output),'inventory':inventory,'records':output}
    def reserve(self, nonce, request_hash, expected_inventory):
        self.audit(expected_inventory)
        if not self._nonce(nonce) or not isinstance(request_hash,str) or len(request_hash)!=64:
            raise Hold('invalid consumption reservation')
        try:
            with closing(self._open()) as db:
                db.execute('BEGIN IMMEDIATE')
                db.execute('INSERT INTO consumption VALUES (?,?,?,?,?,?,?,?)',
                    (nonce,request_hash,self.tip,self.inventory,self.enrollment,'RESERVED',None,None))
                db.commit()
        except sqlite3.IntegrityError as e:raise Hold('consumption challenge already reserved') from e
        except sqlite3.DatabaseError as e:raise Hold('consumption reservation unavailable') from e
        return digest(sorted(self.audit_unpinned()))
    def audit_unpinned(self):
        # Not an authorization method: for returning a new pin to the original
        # caller immediately after its own successful write only.
        with closing(self._open()) as db:
            rows=db.execute('SELECT nonce,status,response_hash FROM consumption ORDER BY nonce').fetchall()
        return [tuple(row) for row in rows]
    def commit(self, nonce, response, expected_inventory):
        self.audit(expected_inventory)
        rh=self._verify_response(nonce,response)
        try:
            with closing(self._open()) as db:
                db.execute('BEGIN IMMEDIATE')
                row=db.execute('SELECT request_hash,status FROM consumption WHERE nonce=?',(nonce,)).fetchone()
                if row is None or row[1]!='RESERVED' or row[0]!=response['body']['request_digest']:
                    raise Hold('consumption reservation disagrees with response')
                cur=db.execute("UPDATE consumption SET status='COMMITTED',response=?,response_hash=? WHERE nonce=? AND status='RESERVED'",
                    (canonical(response),rh,nonce))
                if cur.rowcount!=1:raise Hold('consumption update lost')
                db.commit()
        except sqlite3.DatabaseError as e:raise Hold('consumption commit unavailable') from e
        return digest(sorted(self.audit_unpinned()))
    def verify(self, expected_inventory):
        state=self.audit(expected_inventory)
        if any(s!='COMMITTED' for _,s,_ in state['records']):
            raise Hold('interrupted consumption is HOLD: do not replay')
        return state