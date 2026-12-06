"""SAPPHON-542 reference: externally pinned (simulated) historical journal tips.

The independently retained floor is modelled as a signed append-only SQLite ledger.
This is NOT an independently administered host; shared-root rollback defeats it.
"""
import json
import sqlite3
from succession492 import Hold, public, certified, digest
from handoff532 import _signed

PROTOCOL = 'SAPPHON-542-external-floor-v1'

class ExternalFloor542:
    def __init__(self, db_path, public_key):
        self.db_path = str(db_path)
        self.public_key = public_key
        self.db = sqlite3.connect(self.db_path, timeout=10, isolation_level=None)
        self.db.execute('PRAGMA journal_mode=WAL')
        self.db.execute('PRAGMA synchronous=FULL')
        self.db.execute('CREATE TABLE IF NOT EXISTS retained (seq INTEGER PRIMARY KEY, tip_digest TEXT NOT NULL, journal_ordinal INTEGER NOT NULL, journal_digest TEXT NOT NULL, predecessor TEXT NOT NULL, certificate TEXT NOT NULL, certificate_hash TEXT NOT NULL)')
        self.read()

    def read(self):
        rows = self.db.execute('SELECT seq,tip_digest,journal_ordinal,journal_digest,predecessor,certificate,certificate_hash FROM retained ORDER BY seq').fetchall()
        predecessor = '0'*64
        for index,(seq,tip_hash,journal_ord,journal_hash,prior,raw,cert_hash) in enumerate(rows,1):
            try:
                certificate=json.loads(raw)
                body=_signed(certificate,self.public_key)
            except (ValueError,KeyError,TypeError) as e:
                raise Hold('external floor certificate invalid') from e
            expected={'protocol':PROTOCOL,'sequence':index,'tip_digest':tip_hash,'journal_ordinal':journal_ord,'journal_digest':journal_hash,'predecessor':predecessor}
            if seq!=index or prior!=predecessor or body!=expected or digest(certificate)!=cert_hash or json.dumps(certificate,sort_keys=True,separators=(',',':'))!=raw:
                raise Hold('external floor history invalid')
            predecessor=cert_hash
        if not rows:return None
        return {'sequence':len(rows),'tip_digest':rows[-1][1],'journal_ordinal':rows[-1][2], 'journal_digest':rows[-1][3], 'certificate_hash':predecessor, 'certificate':json.loads(rows[-1][5])}

    def record(self, *, pin, private_key):
        if public(private_key)!=self.public_key:raise Hold('external signer mismatch')
        self.db.execute('BEGIN IMMEDIATE')
        try:
            old=self.read()
            pin_cert=pin['certificate']
            pin_digest=pin['pin_digest']
            journal_ordinal=pin['journal_ordinal']
            journal_digest=pin['journal_digest']
            if old is not None:
                if old['tip_digest']==pin_digest and old['journal_ordinal']==journal_ordinal and old['journal_digest']==journal_digest:
                    self.db.execute('COMMIT')
                    return old['certificate']
                if journal_ordinal!=old['journal_ordinal']+1:
                    raise Hold('external floor advancement mismatch')
            elif journal_ordinal != 0:
                raise Hold('external floor genesis required')
            sequence=1 if old is None else old['sequence']+1
            predecessor='0'*64 if old is None else old['certificate_hash']
            body={'protocol':PROTOCOL,'sequence':sequence,'tip_digest':pin_digest,'journal_ordinal':journal_ordinal,'journal_digest':journal_digest,'predecessor':predecessor}
            signed=certified(private_key,body)
            raw=json.dumps(signed,sort_keys=True,separators=(',',':'))
            self.db.execute('INSERT INTO retained VALUES (?,?,?,?,?,?,?)',(sequence,pin_digest,journal_ordinal,journal_digest,predecessor,raw,digest(signed)))
            self.db.execute('COMMIT')
            return signed
        except BaseException:
            self.db.execute('ROLLBACK')
            raise

    def verify_against(self, pin, *, permit_undelivered=False):
        floor=self.read()
        if floor is None:raise Hold('external floor absent')
        if pin is None:raise Hold('local pin missing')
        if pin['journal_ordinal']==floor['journal_ordinal'] and pin['journal_digest']==floor['journal_digest'] and pin['pin_digest']==floor['tip_digest']:
            return 'MATCH'
        if permit_undelivered and pin['journal_ordinal']==floor['journal_ordinal']+1:
            # Called only after exact local pin-chain validation. This is a possible single unforwarded pin, not finality.
            return 'PENDING'
        raise Hold('external historical floor disagreement')

    def close(self):self.db.close()

class Admission542:
    def __init__(self, admission541, floor, external_private=None):
        self.local=admission541
        self.floor=floor
        self.external_private=external_private

    def check(self):
        state=self.local.validate()
        self.floor.verify_against(state['pin'])
        return 'MATCH'

    def commit(self,request,response,grant,principal_private, *, interruption=None):
        self.check()
        if self.external_private is None:raise Hold('external witness unavailable')
        receipt=self.local.commit(request,response,grant,principal_private)
        if interruption=='after_local_pin':raise InterruptedError('checkpoint transfer interrupted')
        self.floor.record(pin=self.local.validate()['pin'],private_key=self.external_private)
        self.check()
        return receipt

    def recover_external(self):
        # Never accepts arbitrary caller bytes: read verified local tip and independently stored predecessor.
        state=self.local.validate()
        status=self.floor.verify_against(state['pin'],permit_undelivered=True)
        if status=='MATCH':return self.floor.read()['certificate']
        if self.external_private is None:raise Hold('external witness unavailable')
        result=self.floor.record(pin=state['pin'],private_key=self.external_private)
        self.check()
        return result

    def recover_receipt(self, request_digest):
        self.check()
        return self.local.recover_receipt(request_digest)