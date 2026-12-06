"""SAPPHON-536 — sealed historical checkpoint reference.

Signer and database are *locally* administered for qualification. For independent
custody deploy this component on an externally controlled machine, preserve its
signing key and initial enrollment outside the originating authority, and carry
its trusted pinned floor outside all origin-controlled storage.
"""
import json
import secrets
import sqlite3
from pathlib import Path
from succession492 import Hold, ZERO, certified, digest, public
from handoff532 import _signed, _hex

ENROLL = 'SAPPHON-536-sealed-enrollment-v1'
SEAL = 'SAPPHON-536-witness-seal-v1'
CHALLENGE = 'SAPPHON-536-readback-challenge-v1'
ANSWER = 'SAPPHON-536-readback-answer-v1'


def enroll(provisioner_key, witness_public, external_public, handoff_tip, sealer_public):
    if not _hex(handoff_tip): raise Hold('invalid historical handoff')
    return certified(provisioner_key, {'protocol':ENROLL,'witness_public':witness_public,
        'external_public':external_public,'handoff_tip':handoff_tip,'sealer_public':sealer_public})


def verify_enrollment(record, provisioner_public, witness_public, external_public,
                      handoff_tip, sealer_public):
    body=_signed(record, provisioner_public)
    if body != {'protocol':ENROLL,'witness_public':witness_public,
                'external_public':external_public,'handoff_tip':handoff_tip,
                'sealer_public':sealer_public}:
        raise Hold('sealed enrollment identity mismatch')
    return digest(record)


class Sealer536:
    def __init__(self, path, sealer_key, enrollment, provisioner_public,
                 witness_public, external_public, handoff_tip):
        self.key=sealer_key
        self.enrollment=enrollment
        self.witness_public=witness_public
        self.external_public=external_public
        self.handoff_tip=handoff_tip
        self.enrollment_digest=verify_enrollment(enrollment, provisioner_public,
            witness_public, external_public, handoff_tip, public(sealer_key))
        self.path=Path(path)
        self.db=sqlite3.connect(str(self.path),isolation_level=None,timeout=15)
        self.db.execute('PRAGMA synchronous=FULL')
        self.db.execute('CREATE TABLE IF NOT EXISTS seals ('
                        'ordinal INTEGER PRIMARY KEY, previous TEXT NOT NULL, '
                        'witness_ordinal INTEGER NOT NULL, witness_tip TEXT NOT NULL, '
                        'signed_seal TEXT NOT NULL, tip TEXT NOT NULL)')
        self.audit()

    def audit(self):
        previous=ZERO
        observed=0
        rows=self.db.execute('SELECT ordinal,previous,witness_ordinal,witness_tip,signed_seal,tip '
                             'FROM seals ORDER BY ordinal').fetchall()
        for index,(ordinal,prior,wordinal,wtip,raw,tip) in enumerate(rows,1):
            try: certificate=json.loads(raw)
            except (TypeError,ValueError) as exc: raise Hold('corrupt retained seal') from exc
            body=_signed(certificate,public(self.key))
            if (ordinal!=index or prior!=previous or tip!=digest(certificate)
                or not _hex(wtip) or wordinal<=observed or body!={
                    'protocol':SEAL,'ordinal':index,'previous':prior,
                    'witness_ordinal':wordinal,'witness_tip':wtip,
                    'witness_public':self.witness_public,
                    'external_public':self.external_public,
                    'handoff_tip':self.handoff_tip,
                    'enrollment_digest':self.enrollment_digest}):
                raise Hold('retained seal ancestry mismatch')
            previous=tip;observed=wordinal
        return {'ordinal':len(rows),'tip':previous,'witness_ordinal':observed,
                'enrollment_digest':self.enrollment_digest}

    def observe(self, witness):
        # Verify original signed witness observations using their enrolled key.
        state=witness.audit()
        if witness.enrolled_external!=self.external_public or witness.handoff!=self.handoff_tip:
            raise Hold('witness enrollment mismatch')
        if state['ordinal']<1:raise Hold('empty witness cannot seal')
        row=witness.db.execute('SELECT signed_observation,tip FROM observations '
                               'WHERE ordinal=?',(state['ordinal'],)).fetchone()
        if not row:raise Hold('missing signed witness head')
        cert=json.loads(row[0]);body=_signed(cert,self.witness_public)
        if digest(cert)!=state['tip'] or row[1]!=state['tip'] or body.get('ordinal')!=state['ordinal']:
            raise Hold('substituted signed witness head')
        self.db.execute('BEGIN IMMEDIATE')
        try:
            prior=self.audit()
            if state['ordinal']<=prior['witness_ordinal']:
                raise Hold('stale or replayed witness tip')
            body={'protocol':SEAL,'ordinal':prior['ordinal']+1,'previous':prior['tip'],
                  'witness_ordinal':state['ordinal'],'witness_tip':state['tip'],
                  'witness_public':self.witness_public,
                  'external_public':self.external_public,'handoff_tip':self.handoff_tip,
                  'enrollment_digest':self.enrollment_digest}
            cert=certified(self.key,body)
            self.db.execute('INSERT INTO seals VALUES (?,?,?,?,?,?)',
                (body['ordinal'],body['previous'],body['witness_ordinal'],
                 body['witness_tip'],json.dumps(cert,sort_keys=True),digest(cert)))
            self.db.execute('COMMIT')
            return cert
        except BaseException:
            if self.db.in_transaction:self.db.execute('ROLLBACK')
            raise

    def check_witness(self,witness):
        original=self.audit();current=witness.audit()
        if original['witness_ordinal']!=current['ordinal'] or (
            original['witness_ordinal']>0 and original['tip']!=ZERO and
            _signed(json.loads(self.db.execute('SELECT signed_seal FROM seals ORDER BY ordinal DESC LIMIT 1').fetchone()[0]),
                    public(self.key))['witness_tip']!=current['tip']):
            raise Hold('historical witness disagrees with sealed head')
        return original

    def reply(self,request,origin_public):
        challenge=_signed(request,origin_public)
        if (set(challenge)!={'protocol','nonce','enrollment_digest','minimum_ordinal','expected_tip'}
            or challenge['protocol']!=CHALLENGE or not _hex(challenge['nonce'])
            or challenge['enrollment_digest']!=self.enrollment_digest
            or not isinstance(challenge['minimum_ordinal'],int)
            or isinstance(challenge['minimum_ordinal'],bool)
            or challenge['minimum_ordinal']<1 or not _hex(challenge['expected_tip'])):
            raise Hold('invalid authenticated readback request')
        observed=self.audit()
        if (observed['ordinal']<challenge['minimum_ordinal'] or
            observed['tip']!=challenge['expected_tip']):
            raise Hold('retained floor or tip mismatch')
        # Read-only: does not mutate seal/witness/consumption ledgers.
        return certified(self.key,{'protocol':ANSWER,'nonce':challenge['nonce'],
            'request_digest':digest(request),'ordinal':observed['ordinal'],
            'tip':observed['tip'],'witness_ordinal':observed['witness_ordinal'],
            'enrollment_digest':self.enrollment_digest})

    def close(self):self.db.close()


def challenge(origin_key,enrollment_digest,minimum_ordinal,expected_tip,nonce=None):
    n=nonce or secrets.token_hex(32)
    if not _hex(n) or not _hex(expected_tip) or not _hex(enrollment_digest):
        raise Hold('invalid readback challenge input')
    return certified(origin_key,{'protocol':CHALLENGE,'nonce':n,
        'enrollment_digest':enrollment_digest,
        'minimum_ordinal':minimum_ordinal,'expected_tip':expected_tip})


def verify_reply(request,response,origin_public,sealer_public,pinned_enrollment_digest,
                 pinned_floor_ordinal,pinned_tip):
    qb=_signed(request,origin_public);rb=_signed(response,sealer_public)
    if (qb.get('protocol')!=CHALLENGE or rb!={
        'protocol':ANSWER,'nonce':qb.get('nonce'),
        'request_digest':digest(request),'ordinal':rb.get('ordinal'),
        'tip':pinned_tip,'witness_ordinal':rb.get('witness_ordinal'),
        'enrollment_digest':pinned_enrollment_digest}
        or rb['ordinal']<pinned_floor_ordinal or qb.get('expected_tip')!=pinned_tip
        or qb.get('enrollment_digest')!=pinned_enrollment_digest):
        raise Hold('remote sealed readback mismatch')
    return rb


def verify_database_without_signer(path,enrollment,provisioner_public,
                                   witness_public,external_public,handoff_tip,sealer_public):
    """Public-only cross-process verification. Never opens signing-key material."""
    ed=verify_enrollment(enrollment,provisioner_public,witness_public,external_public,
                         handoff_tip,sealer_public)
    db=sqlite3.connect('file:'+str(Path(path).resolve())+'?mode=ro',uri=True)
    try:
        rows=db.execute('SELECT ordinal,previous,witness_ordinal,witness_tip,signed_seal,tip '
                        'FROM seals ORDER BY ordinal').fetchall()
        previous=ZERO;wordinal=0
        for i,(ordinal,prior,n,wt,raw,tip) in enumerate(rows,1):
            doc=json.loads(raw);body=_signed(doc,sealer_public)
            if ordinal!=i or prior!=previous or n<=wordinal or tip!=digest(doc) or body!={
                'protocol':SEAL,'ordinal':i,'previous':prior,'witness_ordinal':n,
                'witness_tip':wt,'witness_public':witness_public,
                'external_public':external_public,'handoff_tip':handoff_tip,
                'enrollment_digest':ed}:
                raise Hold('public-only historical seal mismatch')
            previous=tip;wordinal=n
        return {'ordinal':len(rows),'tip':previous,'witness_ordinal':wordinal}
    finally:db.close()