"""SAPPHON-554: signed append-only external-style TLS highwater reference.

Independent administration is NOT established. The caller must retain the last
signed acknowledgment and trusted witness public key outside the origin's files.
"""
import json, sqlite3, secrets
from pathlib import Path
from succession492 import Hold, canonical, digest, sign, verify, public, ZERO

PROTO='SAPPHON-554-tip-v1'

class Witness554:
    def __init__(self, path, signing_key, operator_public):
        self.path=Path(path); self.key=signing_key; self.operator=operator_public
        with self._db() as db:
            db.execute('CREATE TABLE IF NOT EXISTS tips (ordinal INTEGER PRIMARY KEY, prior TEXT NOT NULL, tls_tip TEXT NOT NULL, receipt TEXT NOT NULL)')
    def _db(self):
        db=sqlite3.connect(self.path, timeout=10)
        db.execute('PRAGMA synchronous=FULL')
        return db
    def audit(self):
        ordinal=0;prior=ZERO;tls_tip=ZERO;last=None
        with self._db() as db:
            rows=db.execute('SELECT ordinal,prior,tls_tip,receipt FROM tips ORDER BY ordinal').fetchall()
        for number,previous,observed,raw in rows:
            try: r=json.loads(raw)
            except (ValueError,TypeError) as e:raise Hold('corrupt highwater receipt') from e
            b=r.get('body',{})
            if (number!=ordinal+1 or previous!=prior or b!={'protocol':PROTO,'ordinal':number,'prior':previous,'tls_tip':observed} or
                canonical(r).decode()!=raw or not verify(public(self.key),b,r.get('signature',''))):
                raise Hold('broken highwater ancestry')
            ordinal=number;prior=digest(r);tls_tip=observed;last=r
        return {'ordinal':ordinal,'receipt_tip':prior,'tls_tip':tls_tip,'receipt':last}
    def retain(self, tls_tip, expected_receipt_tip, signed_origin=None):
        if not isinstance(tls_tip,str) or len(tls_tip)!=64 or any(c not in '0123456789abcdef' for c in tls_tip):raise Hold('invalid tls tip')
        with self._db() as db:
            db.execute('BEGIN IMMEDIATE')
            current=self.audit()
            if current['receipt_tip']!=expected_receipt_tip:raise Hold('stale retained witness')
            if current['ordinal'] and current['tls_tip']==tls_tip:return current['receipt']
            if signed_origin is not None:
                b=signed_origin.get('body',{})
                if b!={'protocol':PROTO,'tls_tip':tls_tip,'predecessor':expected_receipt_tip} or not verify(self.operator,b,signed_origin.get('signature','')):raise Hold('invalid origin authorization')
            else:raise Hold('missing signed origin authorization')
            b={'protocol':PROTO,'ordinal':current['ordinal']+1,'prior':expected_receipt_tip,'tls_tip':tls_tip}
            receipt={'body':b,'signature':sign(self.key,b)}
            db.execute('INSERT INTO tips VALUES(?,?,?,?)',(b['ordinal'],b['prior'],tls_tip,canonical(receipt).decode()))
            db.commit()
            return receipt
    def challenge(self, nonce):
        if not isinstance(nonce,str) or len(nonce)<32:raise Hold('invalid challenge nonce')
        current=self.audit()
        b={'protocol':PROTO,'nonce':nonce,'ordinal':current['ordinal'],'receipt_tip':current['receipt_tip'],'tls_tip':current['tls_tip']}
        return {'body':b,'signature':sign(self.key,b),'retained_receipt':current['receipt']}

def authorization(origin_key,tls_tip,previous):
    b={'protocol':PROTO,'tls_tip':tls_tip,'predecessor':previous}
    return {'body':b,'signature':sign(origin_key,b)}

def verify_challenge(response,nonce,expected_public,pinned_receipt_tip,local_tls_tip):
    b=response.get('body',{});r=response.get('retained_receipt')
    if (b.get('protocol')!=PROTO or b.get('nonce')!=nonce or b.get('receipt_tip')!=pinned_receipt_tip or
        b.get('tls_tip')!=local_tls_tip or not verify(expected_public,b,response.get('signature',''))):raise Hold('remote historical tip mismatch')
    if b['ordinal']:
        if not isinstance(r,dict) or digest(r)!=pinned_receipt_tip or not verify(expected_public,r.get('body',{}),r.get('signature','')) or r['body'].get('tls_tip')!=local_tls_tip:raise Hold('remote historical receipt mismatch')
    elif pinned_receipt_tip!=ZERO:raise Hold('lost witness ancestry')
    return True