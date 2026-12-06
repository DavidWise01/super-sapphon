"""SAPPHON-561 adversarial retained deployment checkpoint qualification."""
import copy,sqlite3,tempfile,unittest
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from succession492 import Hold,digest,public
from highwater561 import CustodianHighwater561,PinnedHighwaterVerifier561

class Highwater561Tests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory();self.addCleanup(tmp.cleanup)
        self.path=Path(tmp.name)/'outside'/'witness.db'
        self.operator=Ed25519PrivateKey.generate()
        self.enrollment='1'*64;self.deployment='2'*64
        self.store=CustodianHighwater561(self.path,public(self.operator),self.enrollment,self.deployment)
        self.store.append(self.operator,'a'*64)
        self.snapshot=self.store.audit()
        self.verifier=PinnedHighwaterVerifier561(public(self.operator),self.enrollment,self.deployment,self.snapshot['tip'],1)
    def test_01_exact_pinned_tip(self):self.assertTrue(self.verifier.check(self.store.audit()))
    def test_02_restart_readback(self):
        restarted=CustodianHighwater561(self.path,public(self.operator),self.enrollment,self.deployment)
        self.assertTrue(self.verifier.check(restarted.audit()))
    def test_03_duplicate_nonce_rejected(self):
        with self.assertRaises(Hold):self.store.append(self.operator,'a'*64)
    def test_04_wrong_operator_rejected(self):
        with self.assertRaises(Hold):self.store.append(Ed25519PrivateKey.generate(),'b'*64)
    def test_05_next_epoch_requires_new_pin(self):
        self.store.append(self.operator,'b'*64)
        with self.assertRaises(Hold):self.verifier.check(self.store.audit())
    def test_06_reenroll_new_tip_explicitly(self):
        self.store.append(self.operator,'b'*64);s=self.store.audit()
        self.assertTrue(PinnedHighwaterVerifier561(public(self.operator),self.enrollment,self.deployment,s['tip'],2).check(s))
    def test_07_missing_database_rejected(self):
        self.path.unlink();new=CustodianHighwater561(self.path,public(self.operator),self.enrollment,self.deployment)
        with self.assertRaises(Hold):self.verifier.check(new.audit())
    def test_08_truncated_table_rejected(self):
        db=sqlite3.connect(self.path);db.execute('DELETE FROM entries');db.commit();db.close()
        with self.assertRaises(Hold):self.verifier.check(self.store.audit())
    def test_09_tampered_payload_rejected(self):
        db=sqlite3.connect(self.path);db.execute('UPDATE entries SET cert=?',(b'{}',));db.commit();db.close()
        with self.assertRaises(Hold):self.store.audit()
    def test_10_tampered_hash_rejected(self):
        db=sqlite3.connect(self.path);db.execute('UPDATE entries SET hash=?',('0'*64,));db.commit();db.close()
        with self.assertRaises(Hold):self.store.audit()
    def test_11_substituted_signer_rejected(self):
        x=copy.deepcopy(self.snapshot);x['certificates'][0]['signature']='0'*128
        with self.assertRaises(Hold):self.verifier.check(x)
    def test_12_substituted_enrollment_rejected(self):
        with self.assertRaises(Hold):PinnedHighwaterVerifier561(public(self.operator),'9'*64,self.deployment,self.snapshot['tip'],1).check(self.snapshot)
    def test_13_substituted_deployment_rejected(self):
        with self.assertRaises(Hold):PinnedHighwaterVerifier561(public(self.operator),self.enrollment,'9'*64,self.snapshot['tip'],1).check(self.snapshot)
    def test_14_fake_pinned_tip_rejected(self):
        with self.assertRaises(Hold):PinnedHighwaterVerifier561(public(self.operator),self.enrollment,self.deployment,'9'*64,1).check(self.snapshot)
    def test_15_missing_pin_rejected(self):
        with self.assertRaises(Hold):PinnedHighwaterVerifier561(public(self.operator),self.enrollment,self.deployment,'',1)
    def test_16_joint_replace_counterexample(self):
        # Entire trust graph can still be replaced by a joint administrator.
        attacker=Ed25519PrivateKey.generate();p=self.path.parent/'attacker.db'
        other=CustodianHighwater561(p,public(attacker),'8'*64,'9'*64)
        other.append(attacker,'c'*64);r=other.audit()
        self.assertTrue(PinnedHighwaterVerifier561(public(attacker),'8'*64,'9'*64,r['tip'],1).check(r))
        with self.assertRaises(Hold):self.verifier.check(r)
    def test_17_bad_nonce_rejected(self):
        with self.assertRaises(Hold):self.store.append(self.operator,'1')
    def test_18_changed_row_nonce_rejected(self):
        db=sqlite3.connect(self.path);db.execute('UPDATE entries SET nonce=?',('d'*64,));db.commit();db.close()
        with self.assertRaises(Hold):self.store.audit()

if __name__=='__main__':unittest.main(verbosity=2)
