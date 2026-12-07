"""SAPPHON-591: signed external reconciliation-highwater reference verifier.

External signer independence and historical checkpoint custody remain unqualified.
"""
import os, json
from pathlib import Path
from succession492 import Hold, ZERO, canonical, certified, digest, public, verify
from crash_replay590 import restart_audit
PROTO='SAPPHON-591-highwater-v1'

def validate_chain(chain, witness_public):
    if not chain: raise Hold('missing witnessed highwater')
    old=None
    for index, cert in enumerate(chain, 1):
        try:
            b=cert['body']
            if (b.get('protocol')!=PROTO or b.get('ordinal')!=index
                or b.get('witness_public')!=witness_public
                or b.get('previous_checkpoint')!=(ZERO if old is None else digest(old))
                or any(type(b.get(k)) is not int or b[k]<0 for k in ('custody_count','reconciliation_count'))
                or b['reconciliation_count']>b['custody_count']
                or any(not isinstance(b.get(k),str) or len(b[k])!=64
                    or any(c not in '0123456789abcdef' for c in b[k])
                    for k in ('custody_tip','recovery_tip','previous_checkpoint'))
                or not verify(witness_public,b,cert['signature'])):
                raise Hold('invalid checkpoint signature or ancestry')
            if old:
                p=old['body']
                if (b['custody_count']<p['custody_count']
                    or b['reconciliation_count']<p['reconciliation_count']
                    or (b['custody_count']==p['custody_count']
                        and (b['custody_tip']!=p['custody_tip'] or b['recovery_tip']!=p['recovery_tip']))
                    or (b['custody_count']>p['custody_count']
                        and b['custody_tip']==p['custody_tip'])):
                    raise Hold('checkpoint rollback or fork')
            old=cert
        except (KeyError, TypeError, ValueError) as e:
            raise Hold('malformed checkpoint') from e
    return chain[-1]['body']

def issue(checker, source_path, witness_key, history=()):
    """Checkpoint only after authentic original readback and full witness history."""
    state=checker.audit_reconciliation()
    original=checker.check_source(source_path)
    if any(state[k]!=original[k] for k in ('count','custody_tip','recovery_tip')):
        raise Hold('original readback mismatch')
    pk=public(witness_key)
    if history: validate_chain(history,pk)
    body={'protocol':PROTO,'ordinal':len(history)+1,
          'previous_checkpoint':digest(history[-1]) if history else ZERO,
          'custody_count':state['count'],'reconciliation_count':state['reconciliation_count'],
          'custody_tip':state['custody_tip'],'recovery_tip':state['recovery_tip'],
          'witness_public':pk}
    result=certified(witness_key,body)
    validate_chain([*history,result],pk)
    return result

def verify_retained(history, witness_public, expected_digest, custody_path,
                    custodian_key, anchor_public, enrollment_tip, floor_tip,
                    origin_public, response_public, source_path):
    """Expected digest MUST be retained beyond mutable source/custody history."""
    state=validate_chain(history,witness_public)
    if (not isinstance(expected_digest,str) or digest(history[-1])!=expected_digest):
        raise Hold('missing or substituted independent retained digest')
    actual=restart_audit(custody_path,custodian_key,anchor_public,enrollment_tip,
        floor_tip,origin_public,response_public,state['custody_tip'],source_path,
        state['reconciliation_count'])
    if actual['count']!=state['custody_count'] or actual['recovery_tip']!=state['recovery_tip']:
        raise Hold('original ancestry mismatches signed witness checkpoint')
    return actual

def retain_create_only(path, checkpoint):
    """Exports without overwrite. Same-domain file is NOT independent retention."""
    target=Path(path)
    raw=canonical(checkpoint)
    fd=os.open(str(target),os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
    with os.fdopen(fd,'wb') as f:
        f.write(raw);f.flush();os.fsync(f.fileno())
    if hasattr(os,'O_DIRECTORY'):
        dfd=os.open(str(target.parent),os.O_RDONLY|os.O_DIRECTORY)
        try:os.fsync(dfd)
        finally:os.close(dfd)
    return digest(checkpoint)
