"""SAPPHON-647: live, fail-closed external-custodian HTTPS reader.

This adapter does not create custodian keys or manufacture a custodian endpoint.
Enrollment (public key, authority identity, HTTPS endpoint, 645 pin and
current external highwater) MUST be furnished through a separately controlled
out-of-band channel. Mere CI configuration is not proof of independence.
"""
import json
import re
import urllib.request
from urllib.parse import urlparse
from dual_highwater614 import H,Hold,raw,pub_bytes
from checkpoint619 import GENESIS
from external_custodian646 import verify_evidence

ALLOWED_MAX=262144
GITHUB_DOMAINS=("github.com","githubusercontent.com","github.io",
                "githubapp.com","github.dev","githubusercontent.com",
                "githubactions.com","githubcopilot.com")
PIN_RE=re.compile(r"^[0-9a-f]{64}$")

def validate_endpoint(url):
    try: p=urlparse(url)
    except (TypeError,ValueError) as exc:raise Hold("custodian endpoint invalid") from exc
    if p.scheme!="https" or not p.hostname or p.port not in (None,443):
        raise Hold("custodian requires HTTPS on 443")
    if p.username or p.password or p.fragment or p.query or p.path!="/sapphon/647/evidence.json":
        raise Hold("custodian endpoint path invalid")
    h=p.hostname.lower().rstrip(".")
    if (h=="localhost" or h.endswith(".localhost") or
        h=="127.0.0.1" or h=="::1" or
        any(h==s or h.endswith("."+s) for s in GITHUB_DOMAINS) or
        not "." in h or h.replace(".","").isdigit()):
        raise Hold("custodian origin not separate from GitHub or is local")
    return h

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,req,fp,code,msg,headers,newurl):
        raise Hold("external custodian redirect refused")

def retrieve_exact(url,transport=None):
    validate_endpoint(url)
    if transport is None:
        req=urllib.request.Request(url,headers={"User-Agent":"SAPPHON-647-custodian-auditor",
                     "Cache-Control":"no-cache","Accept":"application/json"})
        try:
            with urllib.request.build_opener(NoRedirect()).open(req,timeout=20) as resp:
                if resp.status!=200 or resp.geturl()!=url:
                    raise Hold("external custodian source changed")
                result=resp.read(ALLOWED_MAX+1)
        except (OSError,TimeoutError) as exc:
            raise Hold("independent custodian unavailable") from exc
    else:
        result=transport(url)
    if not isinstance(result,bytes) or len(result)>ALLOWED_MAX or not result:
        raise Hold("external custody evidence missing or oversized")
    try: obj=json.loads(result)
    except (ValueError,TypeError) as exc:raise Hold("external custodian JSON malformed") from exc
    if raw(obj)!=result:raise Hold("external evidence canonical bytes mismatch")
    return obj

def evaluate(endpoint,public,identity,operator,checkpoint_digest,
             trusted_external_tip,sequence=1,previous=GENESIS,transport=None):
    """Never derive a trust anchor from the untrusted HTTPS response."""
    if public is None or not identity or not operator or not isinstance(checkpoint_digest,str):
        raise Hold("out-of-band custodian enrollment required")
    if not isinstance(trusted_external_tip,str) or not PIN_RE.fullmatch(trusted_external_tip):
        raise Hold("out-of-band retained highwater required")
    validate_endpoint(endpoint)
    evidence=retrieve_exact(endpoint,transport)
    tip=verify_evidence(evidence,public,identity,operator,checkpoint_digest,
                        trusted_external_tip,sequence,previous)
    return {"evidence_verified":True,"source":endpoint,"tip":tip,
            "source_domain":validate_endpoint(endpoint),
            "external_operator_independence":"UNVERIFIED",
            "independent_finality":"HOLD"}

def live_from_environment():
    """Explicit non-CI enrollment. With no external config, fail CLOSED."""
    import os,base64
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    keys=["SAPPHON647_ENDPOINT","SAPPHON647_PUBLIC_KEY",
          "SAPPHON647_IDENTITY","SAPPHON647_OPERATOR",
          "SAPPHON647_CHECKPOINT645","SAPPHON647_EXTERNAL_TIP"]
    if not all(os.environ.get(k) for k in keys):
        raise Hold("external custodian not enrolled: independent finality HOLD")
    try:
        pub=Ed25519PublicKey.from_public_bytes(base64.b64decode(
             os.environ["SAPPHON647_PUBLIC_KEY"],validate=True))
    except (ValueError,TypeError) as exc:raise Hold("external enrollment key invalid") from exc
    return evaluate(os.environ["SAPPHON647_ENDPOINT"],pub,
                    os.environ["SAPPHON647_IDENTITY"],
                    os.environ["SAPPHON647_OPERATOR"],
                    os.environ["SAPPHON647_CHECKPOINT645"],
                    os.environ["SAPPHON647_EXTERNAL_TIP"])
