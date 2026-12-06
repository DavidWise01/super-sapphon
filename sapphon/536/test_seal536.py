"""SAPPHON-536 focused adversarial qualification; inherited 535 tests also execute."""
import json
import subprocess
import sys
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric import ed25519
from succession492 import Hold, ZERO, public, certified
from test_concurrent535 import Concurrent535Tests
from seal536 import (Sealer536,enroll,verify_enrollment,challenge,verify_reply,
                     verify_database_without_signer)

class Seal536Tests(Concurrent535Tests):
    def setUp(self):
        super().setUp()
        self.sealer_key=ed25519.Ed25519PrivateKey.generate()
        self.provisioner_key=ed25519.Ed25519PrivateKey.generate()
        self.enrollment=enroll(self.provisioner_key,public(self.wkey),
            public(self.outkey),self.f.tip,public(self.sealer_key))
        self.seal_path=Path(self.f.tmp.name)/'sealed536.sqlite'
        self.sealer=self.open_sealer()

    def tearDown(self):
        self.sealer.close()
        super().tearDown()

    def open_sealer(self):
        return Sealer536(self.seal_path,self.sealer_key,self.enrollment,
            public(self.provisioner_key),public(self.wkey),public(self.outkey),self.f.tip)

    def seal_once(self):
        self.take()
        certificate=self.sealer.observe(self.witness)
        return certificate,self.sealer.audit()

    def do_read(self,st=None):
        st=st or self.sealer.audit()
        q=challenge(self.f.origin,self.sealer.enrollment_digest,st['ordinal'],st['tip'])
        r=self.sealer.reply(q,public(self.f.origin))
        return q,r,verify_reply(q,r,public(self.f.origin),public(self.sealer_key),
            self.sealer.enrollment_digest,st['ordinal'],st['tip'])

    def test_31_sealed_signed_history(self):
        certificate,st=self.seal_once()
        self.assertEqual(st['ordinal'],1)
        self.assertEqual(st['witness_ordinal'],1)
        self.assertEqual(self.sealer.check_witness(self.witness),st)

    def test_32_authentic_nonce_bound_readback(self):
        _,st=self.seal_once();q,r,result=self.do_read(st)
        self.assertEqual(result['nonce'],q['body']['nonce'])
        self.assertEqual(result['tip'],st['tip'])

    def test_33_reply_not_reusable_for_new_nonce(self):
        _,st=self.seal_once();q,r,_=self.do_read(st)
        other=challenge(self.f.origin,self.sealer.enrollment_digest,1,st['tip'])
        with self.assertRaises(Hold):verify_reply(other,r,public(self.f.origin),
            public(self.sealer_key),self.sealer.enrollment_digest,1,st['tip'])

    def test_34_retained_floor_rejects_origin_replacement(self):
        _,st=self.seal_once()
        self.c.db.execute('DELETE FROM consumed')
        self.external.db.execute('DELETE FROM pins')
        self.witness.db.execute('DELETE FROM observations')
        self.assertEqual(self.c.assert_aligned()['count'],0)
        with self.assertRaises(Hold):self.sealer.check_witness(self.witness)
        q,r,_=self.do_read(st)
        self.assertEqual(r['body']['tip'],st['tip'])

    def test_35_enrollment_key_substitution(self):
        fake=ed25519.Ed25519PrivateKey.generate()
        with self.assertRaises(Hold):verify_enrollment(self.enrollment,public(fake),
            public(self.wkey),public(self.outkey),self.f.tip,public(self.sealer_key))
        with self.assertRaises(Hold):verify_enrollment(self.enrollment,
            public(self.provisioner_key),public(fake),public(self.outkey),
            self.f.tip,public(self.sealer_key))

    def test_36_restart_exact_head_survival(self):
        _,st=self.seal_once()
        self.sealer.close();self.sealer=self.open_sealer()
        self.assertEqual(self.sealer.audit(),st)
        self.do_read(st)

    def test_37_corrupt_signed_seal_hold(self):
        self.seal_once()
        self.sealer.db.execute('UPDATE seals SET signed_seal=? WHERE ordinal=1',('{}',))
        with self.assertRaises(Hold):self.sealer.audit()

    def test_38_replayed_observation_hold(self):
        self.seal_once()
        with self.assertRaises(Hold):self.sealer.observe(self.witness)

    def test_39_witness_advances_without_seal_then_hold(self):
        self.seal_once();self.take()
        with self.assertRaises(Hold):self.sealer.check_witness(self.witness)
        self.sealer.observe(self.witness)
        self.assertEqual(self.sealer.audit()['ordinal'],2)

    def test_40_public_only_cross_process_replay(self):
        _,st=self.seal_once()
        args=[str(self.seal_path),json.dumps(self.enrollment),
              public(self.provisioner_key),public(self.wkey),public(self.outkey),
              self.f.tip,public(self.sealer_key)]
        code='import json,sys;from seal536 import verify_database_without_signer;print(json.dumps(verify_database_without_signer(sys.argv[1],json.loads(sys.argv[2]),*sys.argv[3:])))'
        p=subprocess.run([sys.executable,'-c',code,*args],cwd=Path(__file__).parent,
                         capture_output=True,text=True,timeout=15)
        self.assertEqual(p.returncode,0,p.stderr)
        self.assertEqual(json.loads(p.stdout)['tip'],st['tip'])

    def test_41_public_readback_has_no_ledger_write(self):
        _,st=self.seal_once()
        before=self.sealer.db.total_changes
        for _ in range(3):self.do_read(st)
        self.assertEqual(before,self.sealer.db.total_changes)

    def test_42_joint_seal_and_origin_rollback_counterexample(self):
        self.seal_once()
        self.c.db.execute('DELETE FROM consumed')
        self.external.db.execute('DELETE FROM pins')
        self.witness.db.execute('DELETE FROM observations')
        self.sealer.db.execute('DELETE FROM seals')
        # With both signed history and pinned floor jointly erased, an empty
        # replacement database looks valid; this is NOT independent finality.
        self.assertEqual(self.sealer.check_witness(self.witness)['ordinal'],0)
        with self.assertRaises(Hold):
            self.sealer.reply(challenge(self.f.origin,self.sealer.enrollment_digest,1,ZERO),public(self.f.origin))

if __name__=='__main__':import unittest;unittest.main()