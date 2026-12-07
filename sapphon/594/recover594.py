"""SAPPHON-594: original signed readback recovery after lost acknowledgement.

The recovery retrieves EXACT retained SAPPHON-593 transcript/response bytes.
It does NOT call readback(), create a substitute response, or consume another
readback challenge. A distinct origin-signed recovery authorization is spent
once in a recovery receipt chain. Independent custody remains HOLD.
"""
import hashlib
import json
import sqlite3
from contextlib import closing

from succession492 import Hold, ZERO, canonical, certified, digest, verify
from witness592 import _hex64
from transcript593 import TranscriptWitness593

PROTO = 'SAPPHON-594-original-transcript-ack-recovery-v1'


class OriginalAckRecovery594(TranscriptWitness593):
    def __init__(self, path, witness_key, checkpoint_public, verifier_public,
                 enrollment_digest, expected_witness_tip=ZERO,
                 expected_transcript_tip=ZERO, expected_recovery_tip=ZERO):
        if not _hex64(expected_recovery_tip):
            raise Hold('missing externally retained recovery highwater')
        self.expected_recovery_tip = expected_recovery_tip
        with closing(sqlite3.connect(str(path), timeout=5)) as db:
            db.execute('PRAGMA synchronous=FULL')
            db.execute("""CREATE TABLE IF NOT EXISTS recovery_receipts594 (
                ordinal INTEGER PRIMARY KEY,
                nonce TEXT NOT NULL UNIQUE,
                original_nonce TEXT NOT NULL UNIQUE,
                request_hash TEXT NOT NULL UNIQUE,
                previous TEXT NOT NULL,
                tip TEXT NOT NULL UNIQUE,
                certificate BLOB NOT NULL)""")
            db.commit()
        super().__init__(path, witness_key, checkpoint_public, verifier_public,
                         enrollment_digest, expected_witness_tip,
                         expected_transcript_tip)

    def _audit(self, db):
        state = super()._audit(db)
        rows = db.execute('SELECT ordinal,nonce,original_nonce,request_hash,previous,tip,certificate '
                          'FROM recovery_receipts594 ORDER BY ordinal').fetchall()
        originals = {
            n:(rhash, response)
            for n,rhash,response in db.execute(
                'SELECT nonce,request_hash,response FROM witness_challenges592')
        }
        transcripts = {
            n:(tip, raw)
            for n,tip,raw in db.execute(
                'SELECT nonce,tip,receipt FROM witness_transcript593')
        }
        prev = ZERO
        for i,(ordinal,nonce,original_nonce,request_hash,previous,tip,raw) in enumerate(rows,1):
            try:
                certificate = json.loads(raw)
                original = originals.get(original_nonce)
                transcript = transcripts.get(original_nonce)
                if original is None or transcript is None:
                    raise Hold('missing original signed response or transcript')
                response_hash = hashlib.sha256(original[1]).hexdigest()
                transcript_hash = hashlib.sha256(transcript[1]).hexdigest()
                expected = {
                    'protocol':PROTO,
                    'ordinal':i,
                    'nonce':nonce,
                    'original_nonce':original_nonce,
                    'request_hash':request_hash,
                    'original_request_hash':original[0],
                    'response_sha256':response_hash,
                    'transcript_sha256':transcript_hash,
                    'transcript_certificate_tip':transcript[0],
                    'previous_recovery_tip':prev,
                    'enrollment_digest':self.enrollment_digest,
                }
                if (ordinal!=i or previous!=prev or not _hex64(nonce)
                    or not _hex64(original_nonce) or not _hex64(request_hash)
                    or nonce==original_nonce or certificate['body']!=expected
                    or canonical(certificate)!=raw
                    or not verify(self.pk,expected,certificate['signature'])
                    or digest(certificate)!=tip):
                    raise Hold('altered signed recovery acknowledgment')
                prev = tip
            except (KeyError,TypeError,ValueError) as exc:
                raise Hold('malformed recovery receipt') from exc
        if prev!=self.expected_recovery_tip:
            raise Hold('externally retained recovery highwater differs')
        return {**state,'recovery_count':len(rows),'recovery_tip':prev}

    def recover_original(self, authorization):
        """One-use recovery authorization, not a second witness readback challenge.

        Caller MUST first independently retain the latest transcript/witness
        tips, and subsequently retain the returned recovery receipt tip.
        """
        try:
            b = authorization['body']
            if (not isinstance(b,dict) or b.get('protocol')!=PROTO
                or b.get('operation')!='recover_original'
                or not _hex64(b.get('nonce'))
                or not _hex64(b.get('original_nonce'))
                or b['nonce']==b['original_nonce']
                or not _hex64(b.get('original_request_hash'))
                or b.get('expected_witness_tip')!=self.expected_tip
                or b.get('expected_transcript_tip')!=self.expected_transcript_tip
                or b.get('expected_recovery_tip')!=self.expected_recovery_tip
                or b.get('enrollment_digest')!=self.enrollment_digest
                or not verify(self.verifier_public,b,authorization['signature'])):
                raise Hold('untrusted original-recovery authorization')
        except (KeyError,TypeError,ValueError) as exc:
            raise Hold('malformed original-recovery authorization') from exc
        with self.lock,closing(sqlite3.connect(self.path,timeout=5)) as db:
            db.execute('PRAGMA synchronous=FULL')
            db.execute('BEGIN IMMEDIATE')
            state = self._audit(db)
            if not state['transcript_count'] or not state['ordinal']:
                raise Hold('no retained original transcript available')
            if db.execute('SELECT 1 FROM recovery_receipts594 WHERE nonce=? OR original_nonce=?',
                          (b['nonce'],b['original_nonce'])).fetchone():
                raise Hold('replayed original recovery or authorization')
            original = db.execute(
                'SELECT request_hash,response FROM witness_challenges592 WHERE nonce=?',
                (b['original_nonce'],)).fetchone()
            row = db.execute(
                'SELECT tip,receipt FROM witness_transcript593 WHERE nonce=?',
                (b['original_nonce'],)).fetchone()
            if original is None or row is None or b['original_request_hash']!=original[0]:
                raise Hold('original exact signed evidence unavailable')
            response_raw=original[1]
            transcript_raw=row[1]
            response=json.loads(response_raw)
            transcript=json.loads(transcript_raw)
            if (canonical(response)!=response_raw
                or canonical(transcript)!=transcript_raw
                or transcript['body'].get('response_sha256')!=hashlib.sha256(response_raw).hexdigest()
                or transcript['body'].get('request_hash')!=original[0]
                or transcript['body'].get('nonce')!=b['original_nonce']
                or digest(transcript)!=row[0]
                or not verify(self.pk,response['body'],response['signature'])
                or not verify(self.pk,transcript['body'],transcript['signature'])):
                raise Hold('substituted original response or transcript')
            receipt_body = {
                'protocol':PROTO,'ordinal':state['recovery_count']+1,
                'nonce':b['nonce'],'original_nonce':b['original_nonce'],
                'request_hash':digest(authorization),
                'original_request_hash':original[0],
                'response_sha256':hashlib.sha256(response_raw).hexdigest(),
                'transcript_sha256':hashlib.sha256(transcript_raw).hexdigest(),
                'transcript_certificate_tip':row[0],
                'previous_recovery_tip':state['recovery_tip'],
                'enrollment_digest':self.enrollment_digest}
            receipt = certified(self.key,receipt_body)
            tip = digest(receipt)
            db.execute('INSERT INTO recovery_receipts594 VALUES(?,?,?,?,?,?,?)',
                       (state['recovery_count']+1,b['nonce'],b['original_nonce'],
                        digest(authorization),state['recovery_tip'],tip,
                        canonical(receipt)))
            self._interrupt('before_recovery_commit')
            db.commit()
            self.expected_recovery_tip = tip
            # Return original certificates, never freshly signed substitutes.
            return {'original_response':response,'original_transcript':transcript,
                    'recovery_certificate':receipt,'recovery_tip':tip}

    def verify_recovery(self,authorization,result,retained_recovery_tip):
        if result.get('recovery_tip')!=retained_recovery_tip:
            raise Hold('unretained recovery highwater')
        cert=result['recovery_certificate'];body=cert['body']
        response=result['original_response'];transcript=result['original_transcript']
        if (digest(cert)!=retained_recovery_tip
            or body.get('request_hash')!=digest(authorization)
            or body.get('original_nonce')!=authorization['body']['original_nonce']
            or body.get('response_sha256')!=hashlib.sha256(canonical(response)).hexdigest()
            or body.get('transcript_sha256')!=hashlib.sha256(canonical(transcript)).hexdigest()
            or body.get('transcript_certificate_tip')!=digest(transcript)
            or not verify(self.pk,body,cert['signature'])):
            raise Hold('incorrect recovered original evidence')
        return self.audit()['recovery_tip']==retained_recovery_tip
