"""SAPPHON-595: read-only recovery of an already-committed SAPPHON-594 receipt.

The returned SAPPHON-594 receipt is the ORIGINAL canonical certificate. No
new recovery, transcript, or challenge row is written. A fresh probe response
is signed for challenge freshness; it does not replace the original receipt.

A trusted external predecessor recovery tip and verified, original recovery
authorization are mandatory. Witness administrative independence remains HOLD.
"""
import hashlib
import json
import sqlite3
from contextlib import closing
from pathlib import Path

from succession492 import Hold, ZERO, canonical, certified, digest, public, verify
from witness592 import _hex64
from recover594 import OriginalAckRecovery594, PROTO as RECOVERY_PROTO

PROTO='SAPPHON-595-committed-recovery-readback-v1'


def readback_committed(db_path, original_authorization, probe,
                       witness_key, checkpoint_public, verifier_public,
                       enrollment_digest, retained_witness_tip,
                       retained_transcript_tip, retained_predecessor_recovery_tip):
    """Read an EXACT one-record pending recovery successor after lost delivery.

    The caller retains the *previous* recovery highwater, which may be ZERO;
    the new recovery tip is only provisionally read from the journal and MUST
    be independently retained before it becomes an accepted successor.
    """
    try:
        p=probe['body']
        a=original_authorization['body']
        if (p.get('protocol')!=PROTO or p.get('operation')!='readback_committed'
            or not _hex64(p.get('nonce'))
            or p.get('original_recovery_request_hash')!=digest(original_authorization)
            or p.get('retained_predecessor_recovery_tip')!=retained_predecessor_recovery_tip
            or p.get('expected_witness_tip')!=retained_witness_tip
            or p.get('expected_transcript_tip')!=retained_transcript_tip
            or p.get('enrollment_digest')!=enrollment_digest
            or not verify(verifier_public,p,probe['signature'])):
            raise Hold('untrusted read-only recovery probe')
        if (a.get('protocol')!=RECOVERY_PROTO or a.get('operation')!='recover_original'
            or not _hex64(a.get('nonce')) or not _hex64(a.get('original_nonce'))
            or a.get('expected_recovery_tip')!=retained_predecessor_recovery_tip
            or a.get('expected_witness_tip')!=retained_witness_tip
            or a.get('expected_transcript_tip')!=retained_transcript_tip
            or a.get('enrollment_digest')!=enrollment_digest
            or not verify(verifier_public,a,original_authorization['signature'])):
            raise Hold('untrusted original recovery authorization')
    except (TypeError,KeyError,ValueError) as exc:
        raise Hold('malformed original authorization or probe') from exc
    if not all(_hex64(v) for v in
               (enrollment_digest,retained_witness_tip,retained_transcript_tip,
                retained_predecessor_recovery_tip)):
        raise Hold('missing externally retained historical pins')

    # Existing DB only: URI mode=ro prevents implicit creation and writes.
    uri=Path(db_path).resolve().as_uri()+'?mode=ro'
    try:
        with closing(sqlite3.connect(uri,uri=True,timeout=5)) as db:
            db.execute('BEGIN')
            recovery_rows=db.execute(
                'SELECT ordinal,nonce,original_nonce,request_hash,previous,tip,certificate '
                'FROM recovery_receipts594 ORDER BY ordinal').fetchall()
            # Exact one unknown successor, not a reconstructed chain.
            matches=[i+1 for i,r in enumerate(recovery_rows)
                     if r[5]==retained_predecessor_recovery_tip]
            if retained_predecessor_recovery_tip==ZERO:
                base_count=0
            elif len(matches)==1:
                base_count=matches[0]
            else:
                raise Hold('retained predecessor absent or ambiguous')
            if len(recovery_rows)!=base_count+1:
                raise Hold('ambiguous or missing committed recovery successor')
            if base_count and recovery_rows[base_count-1][5]!=retained_predecessor_recovery_tip:
                raise Hold('retained predecessor not at historical boundary')
            row=recovery_rows[-1]
            ordinal,nonce,original_nonce,request_hash,previous,observed_tip,raw=row
            if (ordinal!=base_count+1 or previous!=retained_predecessor_recovery_tip
                or nonce!=a['nonce'] or original_nonce!=a['original_nonce']
                or request_hash!=digest(original_authorization)):
                raise Hold('original recovery receipt does not match signed authorization')
            # Audit the entire inherited witness, transcript and recovery journal
            # against independently provided witness/transcript highwaters.
            checker=object.__new__(OriginalAckRecovery594)
            checker.pk=public(witness_key)
            checker.checkpoint_public=checkpoint_public
            checker.verifier_public=verifier_public
            checker.enrollment_digest=enrollment_digest
            checker.expected_tip=retained_witness_tip
            checker.expected_transcript_tip=retained_transcript_tip
            checker.expected_recovery_tip=observed_tip
            state=OriginalAckRecovery594._audit(checker,db)
            if state['recovery_count']!=base_count+1 or state['recovery_tip']!=observed_tip:
                raise Hold('recovery audit not at exact successor')
            # Reject noncanonical historical objects and recover exact bytes.
            original_row=db.execute(
                'SELECT response FROM witness_challenges592 WHERE nonce=?',
                (original_nonce,)).fetchone()
            transcript_row=db.execute(
                'SELECT receipt FROM witness_transcript593 WHERE nonce=?',
                (original_nonce,)).fetchone()
            if original_row is None or transcript_row is None:
                raise Hold('missing exact original evidence')
            raw_response=original_row[0];raw_transcript=transcript_row[0]
            cert=json.loads(raw)
            response=json.loads(raw_response);transcript=json.loads(raw_transcript)
            cb=cert['body']
            if (canonical(cert)!=raw or canonical(response)!=raw_response
                or canonical(transcript)!=raw_transcript
                or digest(cert)!=observed_tip
                or cb.get('response_sha256')!=hashlib.sha256(raw_response).hexdigest()
                or cb.get('transcript_sha256')!=hashlib.sha256(raw_transcript).hexdigest()
                or cb.get('transcript_certificate_tip')!=digest(transcript)
                or not verify(public(witness_key),cb,cert['signature'])):
                raise Hold('recovered historical bytes substituted')
            # Only a response envelope is newly signed; original evidence unchanged.
            envelope=certified(witness_key,{
                'protocol':PROTO,'operation':'readback_result',
                'probe_nonce':p['nonce'],'probe_hash':digest(probe),
                'original_recovery_request_hash':digest(original_authorization),
                'predecessor_recovery_tip':retained_predecessor_recovery_tip,
                'committed_recovery_tip':observed_tip,
                'original_receipt_sha256':hashlib.sha256(raw).hexdigest(),
                'original_response_sha256':hashlib.sha256(raw_response).hexdigest(),
                'original_transcript_sha256':hashlib.sha256(raw_transcript).hexdigest()})
            db.rollback()
            return {'original_recovery_certificate':cert,
                    'original_response':response,
                    'original_transcript':transcript,
                    'probe_response':envelope,
                    'committed_recovery_tip':observed_tip}
    except (sqlite3.DatabaseError,KeyError,TypeError,ValueError) as exc:
        raise Hold('original committed recovery unavailable') from exc


def verify_probe(probe, original_authorization, result, witness_public,
                 trusted_predecessor_tip):
    """Documentary acceptance. Persist the new tip in a separate authority."""
    try:
        b=result['probe_response']['body']
        cert=result['original_recovery_certificate']
        response=result['original_response']
        transcript=result['original_transcript']
        if (b.get('protocol')!=PROTO or b.get('operation')!='readback_result'
            or b.get('probe_nonce')!=probe['body']['nonce']
            or b.get('probe_hash')!=digest(probe)
            or b.get('original_recovery_request_hash')!=digest(original_authorization)
            or b.get('predecessor_recovery_tip')!=trusted_predecessor_tip
            or b.get('committed_recovery_tip')!=result['committed_recovery_tip']
            or b.get('committed_recovery_tip')!=digest(cert)
            or b.get('original_receipt_sha256')!=hashlib.sha256(canonical(cert)).hexdigest()
            or b.get('original_response_sha256')!=hashlib.sha256(canonical(response)).hexdigest()
            or b.get('original_transcript_sha256')!=hashlib.sha256(canonical(transcript)).hexdigest()
            or not verify(witness_public,b,result['probe_response']['signature'])
            or not verify(witness_public,cert['body'],cert['signature'])):
            raise Hold('untrusted original receipt readback')
        return result['committed_recovery_tip']
    except (KeyError,TypeError,ValueError) as exc:
        raise Hold('malformed committed receipt readback') from exc
