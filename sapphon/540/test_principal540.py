"""SAPPHON-540: focused one-use principal and preserved external history tests."""
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric import ed25519
from succession492 import Hold,public,digest,certified
from thirdparty539 import make_readback_request, answer_readback
from test_thirdparty539 import ThirdParty539Tests
from principal540 import PrincipalRegistry540,signed_grant

class Principal540Tests(ThirdParty539Tests):
    def setUp(self):
        super().setUp()
        self.principal=ed25519.Ed25519PrivateKey.generate()
        self.registry_path=Path(self.tmp.name)/'principal.sqlite'
        self.registry=self.open_registry()
        self.addCleanup(self.registry.close)

    def open_registry(self,**kw):
        options=dict(anchor_path=self.anchor,trusted_anchor_digest=self.trusted,
                     principal_public=public(self.principal),origin_public=public(self.f.origin),
                     remote_public=public(self.remote))
        options.update(kw)
        return PrincipalRegistry540(self.registry_path,**options)

    def packet(self):
        q,r=self.pair()
        g=signed_grant(self.principal,q,r,anchor_digest=self.trusted,
                       ordinal=self.a['ordinal'],tip=self.a['tip'])
        return q,r,g

    def record(self):
        q,r,g=self.packet()
        return q,r,g,self.registry.commit(q,r,g,self.principal)

    def test_83_admission(self):
        q,r,g,receipt=self.record()
        self.assertEqual(self.registry.check()['ordinal'],1)
        self.assertEqual(self.registry.recover(digest(q)),receipt)

    def test_84_replay_same_nonce(self):
        q,r,g,rec=self.record()
        with self.assertRaises(Hold):self.registry.commit(q,r,g,self.principal)

    def test_85_two_distinct_nonces(self):
        self.record();self.record()
        self.assertEqual(self.registry.check()['ordinal'],2)

    def test_86_restart_readback(self):
        q,r,g,rec=self.record()
        second=self.open_registry()
        try:self.assertEqual(second.recover(digest(q)),rec)
        finally:second.close()

    def test_87_wrong_grant_signer(self):
        q,r,g=self.packet()
        fake=certified(ed25519.Ed25519PrivateKey.generate(),g['body'])
        with self.assertRaises(Hold):self.registry.commit(q,r,fake,self.principal)

    def test_88_wrong_receipt_signer(self):
        q,r,g=self.packet()
        with self.assertRaises(Hold):self.registry.commit(q,r,g,ed25519.Ed25519PrivateKey.generate())

    def test_89_request_substitution(self):
        q,r,g=self.packet();q2,_=self.pair()
        with self.assertRaises(Hold):self.registry.commit(q2,r,g,self.principal)

    def test_90_response_substitution(self):
        q,r,g=self.packet();q2,r2=self.pair()
        with self.assertRaises(Hold):self.registry.commit(q,r2,g,self.principal)

    def test_91_modified_external_anchor(self):
        q,r,g=self.packet()
        self.anchor.write_text(json.dumps(dict(self.a,tip='d'*64)))
        with self.assertRaises(Hold):self.registry.commit(q,r,g,self.principal)

    def test_92_local_history_truncation(self):
        self.record();self.record()
        self.registry.conn.execute('DELETE FROM admitted WHERE ordinal=2')
        # Without an independently retained tip of the principal journal, deletion
        # of the last row cannot be detected. This is an expected HOLD counterexample.
        self.assertEqual(self.registry.check()['ordinal'],1)

    def test_93_internal_row_corruption(self):
        self.record()
        self.registry.conn.execute("UPDATE admitted SET tip=? WHERE ordinal=1",('a'*64,))
        with self.assertRaises(Hold):self.registry.check()

    def test_94_cross_connection_unique(self):
        q,r,g=self.packet();other=self.open_registry()
        try:
            self.registry.commit(q,r,g,self.principal)
            with self.assertRaises(Hold):other.commit(q,r,g,self.principal)
        finally:other.close()

    def test_95_public_only_subprocess_receipt(self):
        q,r,g,rec=self.record()
        code='import sys;from principal540 import PrincipalRegistry540;r=PrincipalRegistry540(sys.argv[1],anchor_path=sys.argv[2],trusted_anchor_digest=sys.argv[3],principal_public=sys.argv[4],origin_public=sys.argv[5],remote_public=sys.argv[6]);print(r.check()["ordinal"]);r.close()'
        args=[str(self.registry_path),str(self.anchor),self.trusted,public(self.principal),public(self.f.origin),public(self.remote)]
        p=subprocess.run([sys.executable,'-c',code,*args],cwd=Path(__file__).parent,text=True,capture_output=True,timeout=15)
        self.assertEqual(p.returncode,0,p.stderr)
        self.assertEqual(p.stdout.strip(),'1')

    def test_96_origin_rollback_with_surviving_anchor(self):
        self.record()
        self.c.db.execute('DELETE FROM consumed')
        self.external.db.execute('DELETE FROM pins')
        self.witness.db.execute('DELETE FROM observations')
        self.assertEqual(self.registry.check()['ordinal'],1)
        with self.assertRaises(Hold):self.sealer.check_witness(self.witness)

    def test_97_missing_principal_database_is_not_detected_without_pin(self):
        self.record();self.registry.close()
        self.registry_path.unlink()
        fresh=self.open_registry()
        try:self.assertEqual(fresh.check()['ordinal'],0)
        finally:fresh.close()

if __name__=='__main__':
    names=[n for n in dir(Principal540Tests) if n.startswith('test_') and n.split('_')[1].isdigit() and int(n.split('_')[1])>=83]
    result=unittest.TextTestRunner(verbosity=2).run(unittest.TestSuite(Principal540Tests(n) for n in names))
    raise SystemExit(0 if result.wasSuccessful() else 1)