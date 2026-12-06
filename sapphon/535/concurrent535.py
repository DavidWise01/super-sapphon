"""SAPPHON-535: cross-connection serialized consumption + third signed retained receipt.

Local reference: all files and signing keys remain under one container administrator.
No external administration, multi-host atomicity, or power-loss durability is proven.
"""
import contextlib
import fcntl
import json
import os
import sqlite3
from pathlib import Path
from succession492 import Hold, ZERO, certified, digest, public
from handoff532 import _signed
from nonce533 import NonceCustodian533
from external534 import AnchoredCustodian534, ExternalTip534

WITNESS = 'SAPPHON-535-observed-retained-pin-v1'

class Witness535:
    """Independent-key, separate-file signed observer; not independent administration."""
    def __init__(self, path, signing_key, enrolled_external_public, immutable_handoff_tip):
        self.key = signing_key
        self.enrolled_external = enrolled_external_public
        self.handoff = immutable_handoff_tip
        self.db = sqlite3.connect(str(path), isolation_level=None, timeout=15)
        self.db.execute('PRAGMA synchronous=FULL')
        self.db.execute('CREATE TABLE IF NOT EXISTS observations ('
                        'ordinal INTEGER PRIMARY KEY, prior TEXT NOT NULL, '
                        'original_pin TEXT NOT NULL, signed_observation TEXT NOT NULL, tip TEXT NOT NULL)')
        self.audit()

    def audit(self):
        prior = ZERO
        external_prior = ZERO
        last_pin_digest = ZERO
        rows = self.db.execute('SELECT ordinal,prior,original_pin,signed_observation,tip '
                               'FROM observations ORDER BY ordinal').fetchall()
        for expected,(ordinal,old,raw_pin,raw_obs,tip) in enumerate(rows, 1):
            try: pin = json.loads(raw_pin); obs = json.loads(raw_obs)
            except (ValueError,TypeError) as exc: raise Hold('corrupt witness observation') from exc
            pb = _signed(pin, self.enrolled_external)
            ob = _signed(obs, public(self.key))
            if (ordinal != expected or old != prior or tip != digest(obs)
                or pb.get('protocol') != 'SAPPHON-534-retained-tip-v1'
                or pb.get('ordinal') != expected or pb.get('prior') != external_prior
                or pb.get('handoff_tip') != self.handoff
                or ob != {'protocol': WITNESS, 'ordinal': expected, 'prior': prior,
                           'external_pin_digest': digest(pin), 'handoff_tip': self.handoff,
                           'enrolled_external_public': self.enrolled_external}):
                raise Hold('witness historical ancestry mismatch')
            prior = tip
            external_prior = digest(pin)
            last_pin_digest = external_prior
        return {'ordinal':len(rows),'tip':prior,'external_pin_digest':last_pin_digest}

    def observe(self, signed_external_pin):
        pinbody = _signed(signed_external_pin, self.enrolled_external)
        self.db.execute('BEGIN IMMEDIATE')
        try:
            state = self.audit()
            if (pinbody.get('protocol') != 'SAPPHON-534-retained-tip-v1'
                or pinbody.get('ordinal') != state['ordinal']+1
                or pinbody.get('prior') != state['external_pin_digest']
                or pinbody.get('handoff_tip') != self.handoff):
                raise Hold('witness refused substituted or stale external pin')
            body = {'protocol':WITNESS, 'ordinal':state['ordinal']+1,
                    'prior':state['tip'], 'external_pin_digest':digest(signed_external_pin),
                    'handoff_tip':self.handoff,'enrolled_external_public':self.enrolled_external}
            signed = certified(self.key, body)
            self.db.execute('INSERT INTO observations VALUES (?,?,?,?,?)',
                (body['ordinal'],body['prior'],json.dumps(signed_external_pin,sort_keys=True),
                 json.dumps(signed,sort_keys=True),digest(signed)))
            self.db.execute('COMMIT')
            return signed
        except BaseException:
            if self.db.in_transaction: self.db.execute('ROLLBACK')
            raise

    def close(self): self.db.close()

class Custodian535(AnchoredCustodian534):
    def __init__(self, path, key, old_witness_public, origin_public, operator_public,
                 remote_public, immutable_predecessor, external, witness, allow_pending=False):
        self.witness = witness
        self.lockpath = str(Path(path)) + '.535.lock'
        super().__init__(path,key,old_witness_public,origin_public,operator_public,
                         remote_public,immutable_predecessor,external,allow_pending=True)
        if not allow_pending: self.assert_aligned()

    @contextlib.contextmanager
    def _guard(self):
        fd = os.open(self.lockpath, os.O_CREAT|os.O_RDWR,0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            yield
        finally:
            fcntl.flock(fd, fcntl.LOCK_UN)
            os.close(fd)

    def assert_aligned(self):
        local = AnchoredCustodian534.assert_aligned(self)
        remote = self.external.audit()
        witness = self.witness.audit()
        if witness['ordinal'] != remote['ordinal'] or witness['external_pin_digest'] != remote['pin_tip']:
            raise Hold('separately observed checkpoint disagrees with external tip')
        return local

    def consume(self, request, interrupt_stage=None):
        """No reissue of consumed nonce; one global lock covers all three ledgers."""
        with self._guard():
            self.assert_aligned()
            receipt = NonceCustodian533.consume(self,request)
            if interrupt_stage == 'local': raise Hold('injected stop after local commit')
            pin = self.external.pin(receipt)
            if interrupt_stage == 'external': raise Hold('injected stop after external commit')
            self.witness.observe(pin)
            self.assert_aligned()
            return receipt

    def reconcile_pending(self):
        """Recover only the exact next persisted receipt/pin, without nonce reuse."""
        with self._guard():
            local = self.audit_consumed()
            remote = self.external.audit()
            wit = self.witness.audit()
            if local['handoff_tip'] != self.external.handoff or wit['ordinal'] > remote['ordinal']:
                raise Hold('invalid retained ancestry')
            if local['count'] not in (remote['ordinal'],remote['ordinal']+1):
                raise Hold('more than one pending local commit')
            if remote['ordinal'] not in (wit['ordinal'],wit['ordinal']+1):
                raise Hold('more than one pending external observation')
            # Verify that all common prefixes match before extending any ledger.
            local_rows = self.db.execute('SELECT receipt FROM consumed ORDER BY ordinal').fetchall()
            external_rows = self.external.db.execute('SELECT original_receipt,signed_pin FROM pins ORDER BY ordinal').fetchall()
            witness_rows = self.witness.db.execute('SELECT original_pin FROM observations ORDER BY ordinal').fetchall()
            for i,(raw_receipt,raw_pin) in enumerate(external_rows):
                if json.loads(raw_receipt) != json.loads(local_rows[i][0]):
                    raise Hold('external and local prefix differ')
                if i < len(witness_rows) and json.loads(witness_rows[i][0]) != json.loads(raw_pin):
                    raise Hold('witness and external prefix differ')
            if local['count']==remote['ordinal']==wit['ordinal']:
                raise Hold('no pending original receipt')
            if local['count']==remote['ordinal']+1:
                self.external.pin(json.loads(local_rows[-1][0]))
            if self.external.audit()['ordinal']==self.witness.audit()['ordinal']+1:
                raw_pin=self.external.db.execute('SELECT signed_pin FROM pins ORDER BY ordinal DESC LIMIT 1').fetchone()[0]
                self.witness.observe(json.loads(raw_pin))
            return self.assert_aligned()

    def recovery_readback(self, request):
        with self._guard():
            return super().recovery_readback(request)