#!/usr/bin/env python3
"""SAPPHON-245: source-owned external anchor and claimed-restart assessment.
Never treat matched pins, self-declared reboots or signatures as independent
custody. Never authorize recovery.
"""
import argparse,base64,hashlib,json,pathlib,re
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import load_pem_public_key
SCHEMA='sapphon-245-restart-custody-receipt-v1'
HEX=re.compile(r'^[0-9a-f]{64}$')
def canonical(x):return json.dumps(x,sort_keys=True,separators=(',',':'),ensure_ascii=True).encode()
def sha(x):return hashlib.sha256(canonical(x)).hexdigest()
def hash_ok(x):return type(x) is str and HEX.fullmatch(x) is not None

def assess(enrollments,receipts,external_anchors=None):
    faults=[]
    if type(enrollments) is not list or not 1<=len(enrollments)<=12:
        faults.append('ENROLLMENT_INVENTORY_INVALID');enrollments=[]
    if type(receipts) is not list or len(receipts)>24:
        faults.append('RECEIPT_INVENTORY_INVALID');receipts=[]
    if external_anchors is None:external_anchors={}
    if type(external_anchors) is not dict:
        faults.append('EXTERNAL_ANCHOR_INVENTORY_INVALID');external_anchors={}
    by_id={};seen_domains=set();seen_keys=set();enrollment_results=[]
    for i,e in enumerate(enrollments):
        problems=[];out={'index':i,'enrollment_retained':e}
        required={'custodian_id','administrative_domain','key_pem','key_sha256',
                  'provenance_record_sha256','provenance_channel'}
        if type(e) is not dict or set(e)!=required:
            problems.append('ENROLLMENT_SCHEMA_INVALID')
        else:
            ident=e['custodian_id']
            if any(type(e[k]) is not str or not 1<=len(e[k])<=160 for k in
                   ('custodian_id','administrative_domain','provenance_channel')):
                problems.append('IDENTITY_SCHEMA_INVALID')
            if not hash_ok(e['provenance_record_sha256']):problems.append('PROVENANCE_DIGEST_INVALID')
            if type(e['key_pem']) is not str:problems.append('KEY_PEM_INVALID')
            else:
                try:
                    key=load_pem_public_key(e['key_pem'].encode())
                    if not isinstance(key,Ed25519PublicKey):raise ValueError('not ed25519')
                except Exception:problems.append('KEY_PEM_INVALID')
                fp=hashlib.sha256(e['key_pem'].encode()).hexdigest()
                if e['key_sha256']!=fp:problems.append('PUBLIC_KEY_FINGERPRINT_INVALID')
                if fp in seen_keys:problems.append('KEY_SHARED_BETWEEN_CUSTODIANS')
                seen_keys.add(fp)
            if ident in by_id:problems.append('CUSTODIAN_ID_DUPLICATE')
            by_id[ident]=e
            if e['administrative_domain'] in seen_domains:problems.append('DOMAIN_LABEL_DUPLICATE')
            seen_domains.add(e['administrative_domain'])
            pinned=external_anchors.get(ident)
            if pinned is None:problems.append('INDEPENDENT_PROVENANCE_ANCHOR_MISSING')
            elif type(pinned) is not dict or set(pinned)!={'key_sha256','provenance_record_sha256'}:
                problems.append('ANCHOR_SCHEMA_INVALID')
            elif (pinned['key_sha256']!=e['key_sha256'] or
                  pinned['provenance_record_sha256']!=e['provenance_record_sha256']):
                problems.append('ANCHOR_CONTENT_MISMATCH')
            # Matching supplied anchors do not prove out-of-band provisioning.
        out['faults']=sorted(set(problems));faults.extend(problems);enrollment_results.append(out)
    last={};nonce_seen=set();recorded=[]
    for i,r in enumerate(receipts):
        problems=[];entry={'index':i,'complete_receipt_retained':r,'signature_valid':False}
        if type(r) is not dict or set(r)!={'payload','signature_base64'}:
            problems.append('RECEIPT_SCHEMA_INVALID')
        else:
            p=r['payload']
            fields={'schema','custodian_id','challenge_nonce','restart_epoch','session_id',
                    'checkpoint_sha256','fork_a_sha256','fork_b_sha256','predecessor_receipt_sha256'}
            if type(p) is not dict or set(p)!=fields or p.get('schema')!=SCHEMA:
                problems.append('RECEIPT_PAYLOAD_INVALID')
            else:
                ident=p['custodian_id'];enrolled=by_id.get(ident)
                if enrolled is None:problems.append('UNENROLLED_RECEIPT')
                if any(type(p[k]) is not str or not 1<=len(p[k])<=160
                       for k in ('custodian_id','session_id')):
                    problems.append('SESSION_ID_INVALID')
                if any(not hash_ok(p[k]) for k in
                       ('challenge_nonce','checkpoint_sha256','fork_a_sha256','fork_b_sha256')):
                    problems.append('RECEIPT_DIGEST_INVALID')
                if p['predecessor_receipt_sha256'] is not None and not hash_ok(p['predecessor_receipt_sha256']):
                    problems.append('PREDECESSOR_DIGEST_INVALID')
                if type(p['restart_epoch']) is not int or p['restart_epoch']<0:
                    problems.append('RESTART_EPOCH_INVALID')
                if p['challenge_nonce'] in nonce_seen:problems.append('NONCE_REPLAY')
                nonce_seen.add(p['challenge_nonce'])
                if enrolled is not None and type(enrolled.get('key_pem')) is str:
                    try:
                        public=load_pem_public_key(enrolled['key_pem'].encode())
                        if not isinstance(public,Ed25519PublicKey):raise ValueError('not Ed25519')
                        public.verify(base64.b64decode(r['signature_base64'],validate=True),canonical(p))
                        entry['signature_valid']=True
                    except Exception:problems.append('RECEIPT_SIGNATURE_INVALID')
                old=last.get(ident)
                if old is None:
                    if p['restart_epoch']!=0 or p['predecessor_receipt_sha256'] is not None:
                        problems.append('UNANCHORED_FIRST_RECEIPT')
                else:
                    previous,oldhash=old
                    if p['restart_epoch']<=previous['restart_epoch']:problems.append('RESTART_EPOCH_REPLAY')
                    if p['session_id']==previous['session_id']:problems.append('SESSION_LABEL_REPLAY')
                    if p['predecessor_receipt_sha256']!=oldhash:problems.append('RECEIPT_ANCESTRY_BROKEN')
                    for k in ('checkpoint_sha256','fork_a_sha256','fork_b_sha256'):
                        if p[k]!=previous[k]:problems.append('RETAINED_BYTES_DIGEST_CHANGED')
                last[ident]=(p,sha(r))
        faults.extend(problems);entry['faults']=sorted(set(problems));recorded.append(entry)
    counts={ident:sum(type(x) is dict and type(x.get('payload')) is dict and
              x['payload'].get('custodian_id')==ident for x in receipts) for ident in by_id}
    if any(count!=2 for count in counts.values()):faults.append('TWO_SESSION_READBACKS_REQUIRED')
    out={'schema':'sapphon-245-custody-qualification-v1',
         'state':'EXTERNAL_ANCHOR_AND_RESTART_CLAIMS_HOLD',
         'enrollments_retained':enrollment_results,'receipts_retained':recorded,
         'locally_valid_signatures':sum(x['signature_valid'] for x in recorded),
         'declared_domains':sorted(seen_domains),
         'blockers':sorted(set(faults+[
           'ANCHOR_PROVENANCE_INDEPENDENCE_UNVERIFIED',
           'ACTUAL_CUSTODIAN_RESTART_UNVERIFIED',
           'REMOTE_COMPLETE_FORK_BYTES_NOT_OBSERVED',
           'INDEPENDENT_OPERATOR_CONTROL_UNVERIFIED',
           'EXTERNAL_DURABLE_MONOTONIC_HIGHWATER_UNVERIFIED',
           'AUTHENTICATED_UTC_UNVERIFIED'])),
         'independently_authenticated_witnesses':0,'reconciliation':'NO_WINNER_SELECTED',
         'recovery_authorized':False,'lock_cleared':False,'decision':'HOLD'}
    out['evidence_sha256']=sha(out)
    return out

def main():
    ap=argparse.ArgumentParser()
    for name in ('enrollments','receipts','out'):ap.add_argument('--'+name,required=True)
    ap.add_argument('--anchors');a=ap.parse_args()
    def read(path):
        if path is None:return None
        file=pathlib.Path(path)
        if file.stat().st_size>4*1024*1024:raise ValueError('FILE_BOUND')
        return json.loads(file.read_text())
    report=assess(read(a.enrollments),read(a.receipts),read(a.anchors))
    dest=pathlib.Path(a.out);dest.parent.mkdir(parents=True,exist_ok=True)
    dest.write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
    print(report['state'],report['locally_valid_signatures'])
if __name__=='__main__':main()
