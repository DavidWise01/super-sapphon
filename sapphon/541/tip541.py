"""SAPPHON-541: separately signed pin of SAPPHON-540 one-use principal journal.

Reference-only shared-host implementation. Not independent custody or finality.
"""
import json
import sqlite3
from pathlib import Path
from succession492 import Hold, certified, digest, public
from handoff532 import _signed
from principal540 import PrincipalRegistry540

PROTOCOL = 'SAPPHON-541-retained-principal-tip-v1'

class TipWitness541:
    """Distinct signing identity and database. Administrator isolation NOT proven."""
    def __init__(self, path, witness_public):
        self.path = str(path)
        self.witness_public = witness_public
        self.db = sqlite3.connect(self.path, timeout=10, isolation_level=None)
        self.db.execute('PRAGMA journal_mode=WAL')
        self.db.execute('PRAGMA synchronous=FULL')
        self.db.execute('''CREATE TABLE IF NOT EXISTS pins (
           ordinal INTEGER PRIMARY KEY, journal_ordinal INTEGER NOT NULL,
           journal_digest TEXT NOT NULL, prior TEXT NOT NULL,
           signed TEXT NOT NULL, signed_digest TEXT NOT NULL)''')
        self.verify()

    def verify(self):
        rows = self.db.execute('SELECT ordinal,journal_ordinal,journal_digest,prior,signed,signed_digest FROM pins ORDER BY ordinal').fetchall()
        prior = '0' * 64
        last_journal = -1
        for i, (ordinal, journal_ordinal, journal_digest, pred, raw, signed_digest) in enumerate(rows, 1):
            try:
                record = json.loads(raw)
                body = _signed(record, self.witness_public)
            except (ValueError, KeyError, TypeError) as exc:
                raise Hold('pin certificate invalid') from exc
            if (ordinal != i or journal_ordinal != last_journal+1 or pred != prior or
                body != {'protocol':PROTOCOL, 'ordinal':i, 'journal_ordinal':journal_ordinal,
                         'journal_digest':journal_digest, 'prior':prior} or
                digest(record) != signed_digest or
                json.dumps(record, sort_keys=True, separators=(',',':')) != raw):
                raise Hold('retained pin chain corrupt')
            prior = signed_digest
            last_journal = journal_ordinal
        if not rows:
            return None
        return {'journal_ordinal':last_journal,'journal_digest':rows[-1][2],
                'pin_digest':prior,'certificate':json.loads(rows[-1][4])}

    def pin(self, *, principal_ordinal, principal_tip, witness_private):
        if public(witness_private) != self.witness_public:
            raise Hold('witness private key mismatch')
        self.db.execute('BEGIN IMMEDIATE')
        try:
            old = self.verify()
            if old is None:
                if principal_ordinal != 0 or principal_tip != '0'*64:
                    raise Hold('must first pin empty genesis')
                ordinal,prior = 1,'0'*64
            else:
                if principal_ordinal != old['journal_ordinal']+1:
                    raise Hold('pin sequence mismatch')
                ordinal,prior = old['certificate']['body']['ordinal']+1,old['pin_digest']
            body={'protocol':PROTOCOL,'ordinal':ordinal,'journal_ordinal':principal_ordinal,
                  'journal_digest':principal_tip,'prior':prior}
            record=certified(witness_private,body)
            raw=json.dumps(record,sort_keys=True,separators=(',',':'))
            self.db.execute('INSERT INTO pins VALUES (?,?,?,?,?,?)',
                (ordinal,principal_ordinal,principal_tip,prior,raw,digest(record)))
            self.db.execute('COMMIT')
            return record
        except BaseException:
            self.db.execute('ROLLBACK')
            raise

    def close(self): self.db.close()

class Admission541:
    def __init__(self, registry: PrincipalRegistry540, witness: TipWitness541, witness_private=None):
        self.registry=registry
        self.witness=witness
        self.witness_private=witness_private

    def validate(self, *, allow_pending=False):
        local=self.registry.check()
        pin=self.witness.verify()
        if pin is None:
            raise Hold('missing retained witness history')
        if local['ordinal'] == pin['journal_ordinal'] and local['tip'] == pin['journal_digest']:
            return {'status':'MATCH','local':local,'pin':pin}
        if allow_pending and local['ordinal']==pin['journal_ordinal']+1:
            # The exact current persisted receipt must link to the pinned prior tip.
            row=self.registry.conn.execute('SELECT prev FROM admitted WHERE ordinal=?',
                                           (local['ordinal'],)).fetchone()
            if row and row[0] == pin['journal_digest']:
                return {'status':'PENDING','local':local,'pin':pin}
        raise Hold('local journal differs from retained tip')

    def commit(self, request, response, grant, principal_private, *, interrupt_after_commit=False):
        self.validate()
        if self.witness_private is None:
            raise Hold('pin witness offline')
        receipt=self.registry.commit(request,response,grant,principal_private)
        if interrupt_after_commit:
            raise InterruptedError('deliberate interruption after local commit')
        self.witness.pin(principal_ordinal=self.registry.check()['ordinal'],
                         principal_tip=self.registry.check()['tip'],
                         witness_private=self.witness_private)
        self.validate()
        return receipt

    def recover_pin(self):
        pending=self.validate(allow_pending=True)
        if pending['status']=='MATCH':return pending['pin']['certificate']
        if self.witness_private is None:raise Hold('pin witness offline')
        signed=self.witness.pin(principal_ordinal=pending['local']['ordinal'],
                                principal_tip=pending['local']['tip'],
                                witness_private=self.witness_private)
        self.validate()
        return signed

    def recover_receipt(self, request_digest):
        self.validate()
        return self.registry.recover(request_digest)