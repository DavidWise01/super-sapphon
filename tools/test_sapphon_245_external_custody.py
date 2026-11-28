#!/usr/bin/env python3
"""SAPPHON-245: 16 signed custody-claim and ancestry tests."""
import base64,unittest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
import sapphon_245_external_custody as m

def fixture(n=3):
    enrollments=[];receipts=[];anchors={}
    for i in range(n):
        key=Ed25519PrivateKey.generate()
        pem=key.public_key().public_bytes(Encoding.PEM,PublicFormat.SubjectPublicKeyInfo).decode()
        ident='synthetic-'+str(i)
        entry={'custodian_id':ident,'administrative_domain':'claimed-domain-'+str(i),
               'key_pem':pem,'key_sha256':m.hashlib.sha256(pem.encode()).hexdigest(),
               'provenance_record_sha256':format(i+1,'064x'),
               'provenance_channel':'claimed-out-of-band'}
        enrollments.append(entry)
        anchors[ident]={'key_sha256':entry['key_sha256'],
                        'provenance_record_sha256':entry['provenance_record_sha256']}
        previous=None
        for epoch in (0,1):
            p={'schema':m.SCHEMA,'custodian_id':ident,
               'challenge_nonce':format(i*2+epoch+1,'064x'),
               'restart_epoch':epoch,'session_id':ident+'-s'+str(epoch),
               'checkpoint_sha256':'a'*64,'fork_a_sha256':'b'*64,
               'fork_b_sha256':'c'*64,
               'predecessor_receipt_sha256':m.sha(previous) if previous else None}
            r={'payload':p,'signature_base64':base64.b64encode(key.sign(m.canonical(p))).decode()}
            receipts.append(r);previous=r
    return enrollments,receipts,anchors

class Cases(unittest.TestCase):
    def setUp(self):self.e,self.r,self.a=fixture()
    def evaluate(self):return m.assess(self.e,self.r,self.a)
    def test_six_signatures_not_witnesses(self):
        x=self.evaluate();self.assertEqual(x['locally_valid_signatures'],6)
        self.assertEqual(x['independently_authenticated_witnesses'],0)
    def test_recovery_hold(self):
        x=self.evaluate();self.assertFalse(x['recovery_authorized']);self.assertFalse(x['lock_cleared'])
    def test_missing_anchor(self):
        self.a={}
        self.assertIn('INDEPENDENT_PROVENANCE_ANCHOR_MISSING',self.evaluate()['blockers'])
    def test_anchor_mismatch(self):
        self.a[self.e[0]['custodian_id']]['key_sha256']='0'*64
        self.assertIn('ANCHOR_CONTENT_MISMATCH',self.evaluate()['blockers'])
    def test_bad_key_fingerprint(self):
        self.e[0]['key_sha256']='f'*64
        self.assertIn('PUBLIC_KEY_FINGERPRINT_INVALID',self.evaluate()['blockers'])
    def test_reused_key(self):
        self.e[1]['key_pem']=self.e[0]['key_pem']
        self.e[1]['key_sha256']=self.e[0]['key_sha256']
        self.assertIn('KEY_SHARED_BETWEEN_CUSTODIANS',self.evaluate()['blockers'])
    def test_duplicate_domain(self):
        self.e[1]['administrative_domain']=self.e[0]['administrative_domain']
        self.assertIn('DOMAIN_LABEL_DUPLICATE',self.evaluate()['blockers'])
    def test_tampered_payload(self):
        self.r[0]['payload']['fork_a_sha256']='f'*64
        self.assertIn('RECEIPT_SIGNATURE_INVALID',self.evaluate()['blockers'])
    def test_bad_signature(self):
        self.r[0]['signature_base64']=base64.b64encode(bytes(64)).decode()
        self.assertIn('RECEIPT_SIGNATURE_INVALID',self.evaluate()['blockers'])
    def test_replayed_nonce(self):
        self.r[1]['payload']['challenge_nonce']=self.r[0]['payload']['challenge_nonce']
        self.assertIn('NONCE_REPLAY',self.evaluate()['blockers'])
    def test_epoch_replay(self):
        self.r[1]['payload']['restart_epoch']=0
        self.assertIn('RESTART_EPOCH_REPLAY',self.evaluate()['blockers'])
    def test_receipt_predecessor_broken(self):
        self.r[1]['payload']['predecessor_receipt_sha256']='0'*64
        self.assertIn('RECEIPT_ANCESTRY_BROKEN',self.evaluate()['blockers'])
    def test_fork_digest_changed(self):
        self.r[1]['payload']['fork_b_sha256']='f'*64
        self.assertIn('RETAINED_BYTES_DIGEST_CHANGED',self.evaluate()['blockers'])
    def test_missing_second_session(self):
        self.r=[x for x in self.r if x['payload']['restart_epoch']==0]
        self.assertIn('TWO_SESSION_READBACKS_REQUIRED',self.evaluate()['blockers'])
    def test_real_restart_not_verified(self):
        self.assertIn('ACTUAL_CUSTODIAN_RESTART_UNVERIFIED',self.evaluate()['blockers'])
    def test_report_digest(self):
        x=self.evaluate();h=x.pop('evidence_sha256')
        self.assertEqual(m.sha(x),h)
if __name__=='__main__':unittest.main()
