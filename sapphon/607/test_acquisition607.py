"""SAPPHON-607 integration tests for actual 598/605/606 source databases."""
import hashlib
import sqlite3
import tempfile
import unittest
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from succession492 import ZERO, canonical, digest, certified, public
from admission603 import sign, canon, sha, Hold
from test_epoch605 import MultiEpoch605Tests
from nonce_index606 import BoundedNonceIndex606
from accept598 import ExternalAcceptance598
from acquisition607 import OriginalKeeperAcquisition607, verify_acquisition607

class Acquisition607Tests(MultiEpoch605Tests):
    def setUp(self):
        super().setUp()
        self.root=Path(self.temp.name)
        self.source_path=self.root/'original598.sqlite'
        self.index_path=self.root/'index606.sqlite'
        self.acquisition_path=self.root/'acquisition607.sqlite'
        self.adopter=Ed25519PrivateKey.generate()
        self.acquirer=Ed25519PrivateKey.generate()
        self.source_bundle=self.build_original_598()
        self.bundle=self.build_epoch_bundle(self.source_bundle)
        self.source_tip=digest(self.source_bundle['source'])
        # Initialize and populate an actual accepted598 SQLite schema.
        ExternalAcceptance598(self.source_path,self.keeper,public(self.adopter),
                              public(self.verifier),self.trust['enrollment'],ZERO)
        original_raw=canonical(self.source_bundle['original_adoption'])
        envelope_raw=canonical(self.source_bundle['readback_envelope'])
        cert=self.source_bundle['source']
        with sqlite3.connect(self.source_path) as db:
            db.execute("INSERT INTO accepted598 VALUES(?,?,?,?,?,?,?,?,?,?)",(
                1,ZERO,self.source_tip,ZERO,self.source_bundle['source']['body']['adopted_tip'],
                self.source_bundle['source']['body']['challenge_nonce'],
                self.source_bundle['source']['body']['challenge_hash'],
                original_raw,envelope_raw,canonical(cert)))
        ExternalAcceptance598(self.source_path,self.keeper,public(self.adopter),
            public(self.verifier),self.trust['enrollment'],self.source_tip)
        self.epoch_receipt=self.epochs.admit(self.bundle,ZERO)
        self.index=BoundedNonceIndex606(self.index_path,self.acceptor,self.trust,
            public(self.acceptor),batch_size=1)
        self.index_receipt=self.index.admit(self.bundle,self.epoch_receipt,ZERO)
        self.acquirer_service=OriginalKeeperAcquisition607(
            self.acquisition_path,self.acquirer,public(self.verifier),
            self.trust['enrollment'])

    def build_original_598(self):
        nonce='c'*64
        query=certified(self.verifier,dict(
            protocol='SAPPHON-597-original-adoption-readback-v1',
            operation='recover_adoption',nonce=nonce,
            enrollment_digest=self.trust['enrollment']))
        adoption=certified(self.adopter,dict(
            protocol='SAPPHON-596-recovered-highwater-adoption-v1',
            ordinal=1,previous_adoption_tip=ZERO,adopted_recovery_tip='2'*64,
            enrollment_digest=self.trust['enrollment'],
            witness_public=pub(self.a),verifier_public=pub(self.verifier)))
        adoption_raw=canonical(adoption)
        envelope=certified(self.adopter,dict(
            protocol='SAPPHON-597-original-adoption-readback-v1',
            operation='recover_adoption_result',query_nonce=nonce,
            query_hash=digest(query),committed_adoption_tip=digest(adoption),
            predecessor_adoption_tip=ZERO,
            original_adoption_sha256=hashlib.sha256(adoption_raw).hexdigest(),
            enrollment_digest=self.trust['enrollment']))
        envelope_raw=canonical(envelope)
        body=dict(protocol='SAPPHON-598-external-adoption-highwater-v1',
            operation='accept',ordinal=1,previous_acceptance_tip=ZERO,
            predecessor_adoption_tip=ZERO,adopted_tip=digest(adoption),
            challenge_nonce=nonce,challenge_hash=digest(query),
            original_sha256=hashlib.sha256(adoption_raw).hexdigest(),
            readback_sha256=hashlib.sha256(envelope_raw).hexdigest(),
            enrollment_digest=self.trust['enrollment'],
            adopter_public=public(self.adopter),verifier_public=public(self.verifier))
        source=sign(self.keeper,body)
        return dict(source=source,original_adoption=adoption,
                    readback_envelope=envelope,challenge=query)

    def build_epoch_bundle(self,fixture):
        source=fixture['source']; source_tip=sha(source)
        bundle={'source':source,'source_tip':source_tip}
        for side,key,nonce in [('a',self.a,'a'*64),('b',self.b,'b'*64)]:
            identity=self.trust['identity_'+side]; pk=pub(key)
            wc=sign(key,dict(protocol='SAPPHON-600-dual-witness-v1',
                identity=identity,ordinal=1,previous_witness_tip=ZERO,
                source_tip=source_tip,source_previous_tip=ZERO,source_ordinal=1,
                enrollment_digest=self.trust['enrollment'],
                keeper_public=pub(self.keeper),witness_public=pk,
                original_sha256=sha(canon(source))))
            wt=sha(wc)
            q=sign(self.verifier,dict(protocol='SAPPHON-601-original-source-challenge-v1',
                operation='readback',identity=identity,nonce=nonce,
                expected_witness_tip=wt,expected_transcript_tip=ZERO,
                enrollment_digest=self.trust['enrollment']))
            response=sign(key,dict(protocol='SAPPHON-601-original-source-challenge-v1',
                operation='readback_result',identity=identity,ordinal=1,
                nonce=nonce,query_hash=sha(q),original_sha256=sha(canon(source)),
                original_tip=source_tip,witness_tip=wt,previous_transcript_tip=ZERO,
                enrollment_digest=self.trust['enrollment']))
            pn=('d' if side=='a' else 'e')*64
            probe=sign(self.verifier,dict(protocol='SAPPHON-602-original-readback-reconciliation-v1',
                operation='recover',identity=identity,nonce=pn,
                original_request_hash=sha(q),expected_witness_tip=wt,
                expected_predecessor_transcript_tip=ZERO,
                enrollment_digest=self.trust['enrollment']))
            envelope=sign(key,dict(protocol='SAPPHON-602-original-readback-reconciliation-v1',
                operation='recover_result',identity=identity,probe_nonce=pn,
                probe_hash=sha(probe),original_query_hash=sha(q),original_nonce=nonce,
                witness_tip=wt,previous_transcript_tip=ZERO,
                committed_transcript_tip=sha(response),
                exact_response_sha256=sha(canon(response)),
                exact_source_sha256=sha(canon(source)),source_tip=source_tip,
                enrollment_digest=self.trust['enrollment']))
            bundle[side]=dict(witness_certificate=wc,original_query=q,
                original_response=response,recovery_probe=probe,
                recovery_envelope=envelope,previous_transcript_tip=ZERO)
        return bundle

    def query(self,nonce='f'*64):
        return certified(self.verifier,dict(
            protocol='SAPPHON-607-authenticated-original-keeper-acquisition-v1',
            operation='acquire',nonce=nonce,source_598_tip=self.source_tip,
            source_605_tip=digest(self.epoch_receipt),
            source_606_tip=digest(self.index_receipt),
            previous_acquisition_tip=ZERO,enrollment_digest=self.trust['enrollment']))

    def acquire(self,query=None):
        return self.acquirer_service.acquire(
            query or self.query(),self.source_path,self.index_path,self.trust,
            public(self.keeper),public(self.adopter),public(self.acceptor),
            public(self.acceptor),self.source_tip,digest(self.epoch_receipt),
            digest(self.index_receipt),ZERO)

    def test_607_01_exact_original_598_bytes_match_606(self):
        result=self.acquire()
        self.assertEqual(result['original_source'],self.source_bundle['source'])
        self.assertEqual(result['acquisition_receipt']['body']['source_tip'],self.source_tip)

    def test_607_02_598_and_606_heads_reverified(self):
        result=self.acquire()
        self.assertEqual(verify_acquisition607(result,public(self.acquirer),
            public(self.verifier),self.query(),self.source_tip,digest(self.epoch_receipt),
            digest(self.index_receipt),ZERO,self.trust['enrollment']),result['acquisition_tip'])

    def test_607_03_source_db_is_read_only(self):
        before=self.source_path.stat().st_size
        self.acquire()
        self.assertEqual(self.source_path.stat().st_size,before)

    def test_607_04_index_db_is_read_only(self):
        before=self.index_path.stat().st_size
        self.acquire()
        self.assertEqual(self.index_path.stat().st_size,before)

    def test_607_05_wrong_598_pin_holds(self):
        with self.assertRaises(Hold):
            self.acquirer_service.acquire(self.query(),self.source_path,self.index_path,
                self.trust,public(self.keeper),public(self.adopter),public(self.acceptor),
                public(self.acceptor),'9'*64,digest(self.epoch_receipt),
                digest(self.index_receipt),ZERO)

    def test_607_06_wrong_605_pin_holds(self):
        with self.assertRaises(Hold):
            self.acquirer_service.acquire(self.query(),self.source_path,self.index_path,
                self.trust,public(self.keeper),public(self.adopter),public(self.acceptor),
                public(self.acceptor),self.source_tip,'9'*64,digest(self.index_receipt),ZERO)

    def test_607_07_wrong_606_pin_holds(self):
        with self.assertRaises(Hold):
            self.acquirer_service.acquire(self.query(),self.source_path,self.index_path,
                self.trust,public(self.keeper),public(self.adopter),public(self.acceptor),
                public(self.acceptor),self.source_tip,digest(self.epoch_receipt),'9'*64,ZERO)

    def test_607_08_source_and_index_substitution_holds(self):
        self.acquire()
        # Alter the original database receipt: 598 audit must reject it.
        with sqlite3.connect(self.source_path) as db:
            db.execute("UPDATE accepted598 SET receipt=?",(b'{}',))
        with self.assertRaises(Hold):
            OriginalKeeperAcquisition607._read_source(
                self.source_path,public(self.keeper),public(self.adopter),
                public(self.verifier),self.trust['enrollment'],self.source_tip)

    def test_607_09_one_use_acquisition_nonce(self):
        q=self.query()
        self.acquire(q)
        with self.assertRaises(Hold):self.acquire(q)

    def test_607_10_acquisition_journal_restart(self):
        result=self.acquire()
        reopened=OriginalKeeperAcquisition607(self.acquisition_path,self.acquirer,
            public(self.verifier),self.trust['enrollment'],result['acquisition_tip'])
        self.assertEqual(reopened.audit()['count'],1)

    def test_607_11_stale_acquisition_tip_holds(self):
        result=self.acquire()
        with self.assertRaises(Hold):
            OriginalKeeperAcquisition607(self.acquisition_path,self.acquirer,
                public(self.verifier),self.trust['enrollment'],ZERO)

    def test_607_12_precommit_rollback(self):
        self.acquirer_service.interrupt=lambda _:(_ for _ in ()).throw(RuntimeError('cut'))
        with self.assertRaises(RuntimeError):self.acquire()
        self.assertEqual(self.acquirer_service.audit()['count'],0)

    def test_607_13_acquisition_signature_substitution(self):
        result=self.acquire()
        forged=certified(Ed25519PrivateKey.generate(),result['acquisition_receipt']['body'])
        result={**result,'acquisition_receipt':forged}
        with self.assertRaises(Hold):
            verify_acquisition607(result,public(self.acquirer),public(self.verifier),
                self.query(),self.source_tip,digest(self.epoch_receipt),
                digest(self.index_receipt),ZERO,self.trust['enrollment'])

if __name__=='__main__':
    names=sorted(n for n in vars(Acquisition607Tests) if n.startswith('test_607_'))
    outcome=unittest.TextTestRunner(verbosity=2).run(
        unittest.TestSuite(Acquisition607Tests(n) for n in names))
    raise SystemExit(0 if outcome.wasSuccessful() else 1)
