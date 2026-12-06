"""SAPPHON-558 out-of-band pinned enrollment and retained checkpoint reference.

Distinct filesystem path is not independent administration. A custodian must actually
control this directory and its verifier pins separately for independent finality.
"""
import json
import os
from pathlib import Path
from succession492 import Hold, canonical, certified, digest, public, verify
from detached557 import DetachedOperator557, IndependentVerifier557, signed_challenge

PROTOCOL = 'SAPPHON-558-out-of-band-enrollment-v1'


def provision_record(operator_key, origin_public, original_certificate, domain):
    if not isinstance(domain,str) or not domain or len(domain)>128 or not isinstance(original_certificate,dict):
        raise Hold('invalid custodian domain or certificate')
    operator_public=public(operator_key)
    if not verify(operator_public, original_certificate.get('body',{}), original_certificate.get('signature','')):
        raise Hold('historical certificate not signed by enrolled custodian')
    return certified(operator_key, {'protocol':PROTOCOL, 'domain':domain,
        'operator_public':operator_public, 'origin_public':origin_public,
        'original_tip':digest(original_certificate), 'original_certificate':original_certificate})


class FrozenEnrollment558:
    """Install once with O_EXCL; preserve external pin independently of origin.

    A local path and a single administrator are insufficient for security against
    coordinated pin/file replacement. No claimed tamper-proof storage semantics.
    """
    def __init__(self, path, pinned_record_digest, domain):
        self.path=Path(path);self.pin=pinned_record_digest;self.domain=domain
        if not isinstance(pinned_record_digest,str) or len(pinned_record_digest)!=64:
            raise Hold('absent external immutable enrollment pin')
    def _verify(self, certificate):
        if not isinstance(certificate,dict) or digest(certificate)!=self.pin:
            raise Hold('out-of-band pin does not match enrollment')
        b=certificate.get('body',{})
        if (not isinstance(b,dict) or b.get('protocol')!=PROTOCOL or b.get('domain')!=self.domain or
            not isinstance(b.get('operator_public'),str) or not isinstance(b.get('origin_public'),str) or
            not verify(b['operator_public'], b, certificate.get('signature','')) or
            digest(b.get('original_certificate'))!=b.get('original_tip') or
            not verify(b['operator_public'], b['original_certificate'].get('body',{}),
                b['original_certificate'].get('signature',''))):
            raise Hold('invalid original custodian enrollment')
        return b
    def install(self, certificate):
        self._verify(certificate)
        self.path.parent.mkdir(parents=True,exist_ok=True)
        raw=canonical(certificate)
        try:fd=os.open(self.path,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
        except FileExistsError:
            if self.read()!=certificate:raise Hold('conflicting out-of-band enrollment')
            return False
        try:
            with os.fdopen(fd,'wb') as f:
                f.write(raw);f.flush();os.fsync(f.fileno())
            # fsync directory best-effort durability on POSIX
            if hasattr(os,'O_DIRECTORY'):
                dfd=os.open(self.path.parent,os.O_RDONLY|os.O_DIRECTORY)
                try:os.fsync(dfd)
                finally:os.close(dfd)
        except BaseException:
            # A partially written record intentionally remains and causes HOLD.
            raise
        return True
    def read(self):
        try:raw=self.path.read_bytes();cert=json.loads(raw)
        except (OSError,ValueError) as e:raise Hold('out-of-band enrollment missing or corrupt') from e
        if canonical(cert)!=raw:raise Hold('noncanonical external enrollment')
        self._verify(cert)
        return cert
    def verifier(self):
        b=self._verify(self.read())
        return IndependentVerifier557(b['operator_public'],b['original_tip'])
    def challenge(self, operator_database, operator_signer, origin_signer, nonce, local_history=None):
        b=self._verify(self.read())
        if public(operator_signer)!=b['operator_public'] or public(origin_signer)!=b['origin_public']:
            raise Hold('unrecognized retained or originating key')
        authority=DetachedOperator557(operator_database,operator_signer,b['operator_public'],b['original_tip'],b['origin_public'])
        response=authority.challenge(signed_challenge(origin_signer,nonce,b['original_tip']))
        self.verifier().check(response,nonce,local_history)
        return response