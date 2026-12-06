"""SAPPHON-540 reference: separately keyed admission signer + persistent one-use ledger.
Cryptographically distinct principal != independently administered host. AUTHORITY HOLD.
"""
import json
import sqlite3
from pathlib import Path
from succession492 import Hold, certified, digest, public
from handoff532 import _signed, _hex
from thirdparty539 import verify_readback, load_anchor

GRANT='SAPPHON-540-principal-grant-v1'
RECEIPT='SAPPHON-540-principal-receipt-v1'

def signed_grant(private_key, req, response, *, anchor_digest, ordinal, tip):
    q=req['body']
    return certified(private_key, {'protocol':GRANT,'nonce':q['nonce'],
        'anchor_digest':anchor_digest,'request_digest':digest(req),
        'response_digest':digest(response),'ordinal':ordinal,'tip':tip})

class PrincipalRegistry540:
    def __init__(self, db_path, *, anchor_path, trusted_anchor_digest, principal_public, origin_public, remote_public):
        self.db_path=str(db_path)
        self.anchor_path=str(anchor_path)
        self.trusted_anchor_digest=trusted_anchor_digest
        self.principal_public=principal_public
        anchor=load_anchor(anchor_path,trusted_digest=trusted_anchor_digest)
        if (anchor['origin_public']!=origin_public or anchor['remote_public']!=remote_public
            or principal_public in (origin_public,remote_public)):
            raise Hold('principal enrollment identity mismatch')
        self.conn=sqlite3.connect(self.db_path, timeout=10, isolation_level=None)
        self.conn.execute('PRAGMA synchronous=FULL')
        self.conn.execute('PRAGMA journal_mode=WAL')
        self.conn.execute('CREATE TABLE IF NOT EXISTS admitted (ordinal INTEGER PRIMARY KEY, nonce TEXT NOT NULL UNIQUE, request_digest TEXT NOT NULL UNIQUE, receipt TEXT NOT NULL, receipt_digest TEXT NOT NULL, prev TEXT NOT NULL, tip TEXT NOT NULL)')
        self.check()

    def _rows(self):
        return self.conn.execute('SELECT ordinal,nonce,request_digest,receipt,receipt_digest,prev,tip FROM admitted ORDER BY ordinal').fetchall()

    def check(self):
        load_anchor(self.anchor_path,trusted_digest=self.trusted_anchor_digest)
        rows=self._rows()
        previous='0'*64
        seen=set()
        for ordinal,nonce,req_digest,raw,rec_digest,prev,tip in rows:
            try:
                record=json.loads(raw)
                body=_signed(record,self.principal_public)
            except (ValueError,KeyError,TypeError) as e:
                raise Hold('corrupted principal receipt') from e
            if (ordinal!=len(seen)+1 or nonce in seen or prev!=previous or
                body!={'protocol':RECEIPT,'ordinal':ordinal,'nonce':nonce,
                      'request_digest':req_digest,'prev':prev,'tip':tip,'anchor_digest':self.trusted_anchor_digest} or
                digest(record)!=rec_digest or json.dumps(record,sort_keys=True,separators=(',',':'))!=raw):
                raise Hold('principal history corrupted')
            previous=rec_digest
            seen.add(nonce)
        return {'ordinal':len(rows),'tip':previous}

    def commit(self, request, response, grant, principal_private):
        if public(principal_private)!=self.principal_public:
            raise Hold('principal signer mismatch')
        verified=verify_readback(request,response,anchor_path=self.anchor_path,trusted_digest=self.trusted_anchor_digest)
        a=load_anchor(self.anchor_path,trusted_digest=self.trusted_anchor_digest)
        g=_signed(grant,self.principal_public)
        expect={'protocol':GRANT,'nonce':request['body']['nonce'],
            'anchor_digest':self.trusted_anchor_digest,'request_digest':digest(request),
            'response_digest':digest(response),'ordinal':a['ordinal'],'tip':a['tip']}
        if g!=expect or verified['tip']!=a['tip']:
            raise Hold('external principal grant mismatch')
        self.conn.execute('BEGIN IMMEDIATE')
        try:
            state=self.check()
            if self.conn.execute('SELECT 1 FROM admitted WHERE nonce=? OR request_digest=?',
                    (g['nonce'],g['request_digest'])).fetchone():
                raise Hold('nonce already consumed')
            ordinal=state['ordinal']+1
            body={'protocol':RECEIPT,'ordinal':ordinal,'nonce':g['nonce'],
                'request_digest':g['request_digest'],'prev':state['tip'],
                'tip':digest(grant),'anchor_digest':self.trusted_anchor_digest}
            receipt=certified(principal_private,body)
            raw=json.dumps(receipt,sort_keys=True,separators=(',',':'))
            self.conn.execute('INSERT INTO admitted VALUES (?,?,?,?,?,?,?)',
                (ordinal,g['nonce'],g['request_digest'],raw,digest(receipt),state['tip'],digest(grant)))
            self.conn.execute('COMMIT')
            return receipt
        except BaseException:
            self.conn.execute('ROLLBACK')
            raise

    def recover(self, request_digest):
        self.check()
        row=self.conn.execute('SELECT receipt FROM admitted WHERE request_digest=?',(request_digest,)).fetchone()
        if row is None:raise Hold('receipt not retained')
        return json.loads(row[0])

    def close(self):self.conn.close()