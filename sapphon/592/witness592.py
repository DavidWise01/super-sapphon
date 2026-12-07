"""SAPPHON-592: separately persisted signed witness reference service.

Separate SQLite is not independent administration. Caller must retain witness
highwater outside this mutable witness database. Authority remains HOLD.
"""
import json, sqlite3, threading
from contextlib import closing
from succession492 import Hold, ZERO, canonical, certified, digest, public, verify
from highwater591 import validate_chain

PROTO='SAPPHON-592-external-witness-v1'
def _hex64(v):
    return isinstance(v,str) and len(v)==64 and all(c in '0123456789abcdef' for c in v)

class Witness592:
    def __init__(self,path,witness_key,checkpoint_public,verifier_public,
                 enrollment_digest,expected_witness_tip=ZERO):
        self.path=str(path);self.key=witness_key;self.pk=public(witness_key)
        self.checkpoint_public=checkpoint_public;self.verifier_public=verifier_public
        self.enrollment_digest=enrollment_digest;self.expected_tip=expected_witness_tip
        self.lock=threading.RLock()
        if not all(_hex64(x) for x in (enrollment_digest,expected_witness_tip)):
            raise Hold('missing trusted enrollment or highwater')
        with closing(sqlite3.connect(self.path,timeout=5)) as db:
            db.execute('PRAGMA synchronous=FULL')
            db.execute("""CREATE TABLE IF NOT EXISTS witness592 (
                ordinal INTEGER PRIMARY KEY, prior TEXT NOT NULL,
                tip TEXT NOT NULL UNIQUE, checkpoint BLOB NOT NULL,
                checkpoint_digest TEXT NOT NULL UNIQUE, receipt BLOB NOT NULL)""")
            db.execute("""CREATE TABLE IF NOT EXISTS witness_challenges592 (
                nonce TEXT PRIMARY KEY, request_hash TEXT NOT NULL UNIQUE,
                response BLOB NOT NULL)""")
            db.commit()
        self.audit()

    def _audit(self,db):
        rows=db.execute('SELECT ordinal,prior,tip,checkpoint,checkpoint_digest,receipt FROM witness592 ORDER BY ordinal').fetchall()
        history=[];prior=ZERO
        for i,(n,prev,tip,raw,cp_digest,raw_receipt) in enumerate(rows,1):
            try:
                cp=json.loads(raw);receipt=json.loads(raw_receipt);b=receipt['body']
                expected={'protocol':PROTO,'operation':'admit','ordinal':i,
                    'previous_witness_tip':prior,'checkpoint_digest':cp_digest,
                    'enrollment_digest':self.enrollment_digest,
                    'checkpoint_public':self.checkpoint_public}
                if (n!=i or prev!=prior or canonical(cp)!=raw
                    or canonical(receipt)!=raw_receipt or digest(cp)!=cp_digest
                    or b!=expected or not verify(self.pk,b,receipt['signature'])
                    or digest(receipt)!=tip):
                    raise Hold('altered witness admission')
                history.append(cp)
                validate_chain(history,self.checkpoint_public)
                if i==1 and cp_digest!=self.enrollment_digest:
                    raise Hold('untrusted enrolled genesis checkpoint')
                prior=tip
            except (ValueError,TypeError,KeyError,IndexError) as exc:
                raise Hold('malformed witness admission') from exc
        if prior!=self.expected_tip:raise Hold('retained witness highwater differs')
        challenges=db.execute('SELECT nonce,request_hash,response FROM witness_challenges592').fetchall()
        known_tips={r[2] for r in rows}
        for nonce,request_hash,raw in challenges:
            try:
                response=json.loads(raw);body=response['body']
                if (not _hex64(nonce) or not _hex64(request_hash)
                    or canonical(response)!=raw or body.get('protocol')!=PROTO
                    or body.get('operation')!='readback' or body.get('nonce')!=nonce
                    or body.get('request_hash')!=request_hash
                    or body.get('witness_tip') not in known_tips
                    or not verify(self.pk,body,response['signature'])):
                    raise Hold('tampered witness challenge transcript')
            except (ValueError,KeyError,TypeError) as exc:
                raise Hold('malformed witness challenge transcript') from exc
        return {'ordinal':len(rows),'witness_tip':prior,
                'checkpoint_digest':digest(history[-1]) if history else ZERO,
                'history':history,'challenges':len(challenges)}

    def audit(self):
        with self.lock,closing(sqlite3.connect(self.path,timeout=5)) as db:
            return self._audit(db)

    def admit(self,checkpoint,expected_witness_tip):
        with self.lock:
            if expected_witness_tip!=self.expected_tip:
                raise Hold('stale externally retained witness highwater')
            with closing(sqlite3.connect(self.path,timeout=5)) as db:
                db.execute('BEGIN IMMEDIATE');state=self._audit(db)
                if state['ordinal']==0 and digest(checkpoint)!=self.enrollment_digest:
                    raise Hold('genesis must match independently enrolled checkpoint digest')
                history=[*state['history'],checkpoint]
                validate_chain(history,self.checkpoint_public)
                ordinal=len(history)
                body={'protocol':PROTO,'operation':'admit','ordinal':ordinal,
                    'previous_witness_tip':state['witness_tip'],
                    'checkpoint_digest':digest(checkpoint),
                    'enrollment_digest':self.enrollment_digest,
                    'checkpoint_public':self.checkpoint_public}
                receipt=certified(self.key,body);tip=digest(receipt)
                db.execute('INSERT INTO witness592 VALUES (?,?,?,?,?,?)',(
                    ordinal,state['witness_tip'],tip,canonical(checkpoint),
                    digest(checkpoint),canonical(receipt)))
                self._interrupt('before_admission_commit')
                db.commit()
                self.expected_tip=tip
                return receipt

    def readback(self,challenge):
        """One-use signature-gated readback; nonce and response share a transaction."""
        try:
            body=challenge['body']
            if (body.get('protocol')!=PROTO or body.get('operation')!='readback'
                or not _hex64(body.get('nonce'))
                or not _hex64(body.get('expected_witness_tip'))
                or body.get('enrollment_digest')!=self.enrollment_digest
                or not verify(self.verifier_public,body,challenge['signature'])):
                raise Hold('unauthenticated witness readback challenge')
        except (TypeError,KeyError) as exc:
            raise Hold('malformed witness readback challenge') from exc
        with self.lock,closing(sqlite3.connect(self.path,timeout=5)) as db:
            db.execute('BEGIN IMMEDIATE');state=self._audit(db)
            if body['expected_witness_tip']!=state['witness_tip'] or state['ordinal']==0:
                raise Hold('witness highwater missing or stale')
            if db.execute('SELECT 1 FROM witness_challenges592 WHERE nonce=?',
                          (body['nonce'],)).fetchone():
                raise Hold('replayed witness readback challenge')
            result=certified(self.key,{'protocol':PROTO,'operation':'readback',
                'nonce':body['nonce'],'request_hash':digest(challenge),
                'witness_tip':state['witness_tip'],
                'checkpoint_digest':state['checkpoint_digest'],
                'ordinal':state['ordinal']})
            db.execute('INSERT INTO witness_challenges592 VALUES(?,?,?)',(
                body['nonce'],digest(challenge),canonical(result)))
            self._interrupt('before_challenge_commit')
            db.commit()
            return result

    def _interrupt(self,point):return None

def verify_readback(challenge,response,witness_public,
                    retained_witness_tip,retained_checkpoint_digest):
    try:
        b=response['body']
        if (b.get('protocol')!=PROTO or b.get('operation')!='readback'
            or b.get('nonce')!=challenge['body']['nonce']
            or b.get('request_hash')!=digest(challenge)
            or b.get('witness_tip')!=retained_witness_tip
            or b.get('checkpoint_digest')!=retained_checkpoint_digest
            or not verify(witness_public,b,response['signature'])):
            raise Hold('witness response fails external historical pins')
        return True
    except (KeyError,TypeError,ValueError) as exc:
        raise Hold('malformed signed witness response') from exc
