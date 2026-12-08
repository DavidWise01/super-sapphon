"""SAPPHON-606: bounded persistent nonce-index adversarial qualification.

Uses signed synthetic source/witness epochs from SAPPHON-605 fixture. The
SQLite uniqueness constraint is global; audit memory is bounded by batch_size.
"""
import os, sqlite3, unittest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from admission603 import Hold, ZERO, sha, pub
from test_epoch605 import MultiEpoch605Tests
from nonce_index606 import BoundedNonceIndex606

class NonceIndex606Tests(MultiEpoch605Tests):
    def setUp(self):
        super().setUp()
        self.index_path=self.path.with_name('nonce-index606.sqlite')
        self.index=BoundedNonceIndex606(self.index_path,self.acceptor,self.trust,
            pub(self.acceptor),batch_size=1)

    def add_two(self):
        receipt1=self.epochs.admit(self.bundle,ZERO)
        index1=self.index.admit(self.bundle,receipt1,ZERO)
        next_bundle=self.successor(self.bundle)
        receipt2=self.epochs.admit(next_bundle,sha(receipt1))
        index2=self.index.admit(next_bundle,receipt2,sha(index1))
        return receipt1,index1,next_bundle,receipt2,index2

    def test_606_01_two_epoch_bounded_index(self):
        self.add_two()
        self.assertEqual(self.index.audit()['count'],2)

    def test_606_02_restart_external_tip(self):
        _,_,_,_,tip=self.add_two()
        reopened=BoundedNonceIndex606(self.index_path,self.acceptor,self.trust,
            pub(self.acceptor),sha(tip),batch_size=1)
        self.assertEqual(reopened.audit()['count'],2)

    def test_606_03_stale_external_tip_holds(self):
        self.add_two()
        with self.assertRaises(Hold):
            BoundedNonceIndex606(self.index_path,self.acceptor,self.trust,
                pub(self.acceptor),ZERO,batch_size=1)

    def test_606_04_global_nonce_primary_key(self):
        self.add_two()
        with sqlite3.connect(self.index_path) as db:
            row=db.execute('SELECT nonce FROM nonce606 LIMIT 1').fetchone()[0]
            with self.assertRaises(sqlite3.IntegrityError):
                db.execute("INSERT INTO nonce606 VALUES(?,?,?,?,?,?,?,?)",
                    (row,'attacker',99,99,'f'*64,'e'*64,ZERO,'d'*64))

    def test_606_05_missing_nonce_row_holds(self):
        _,_,_,_,tip=self.add_two()
        with sqlite3.connect(self.index_path) as db:
            db.execute("DELETE FROM nonce606 WHERE epoch=2")
        with self.assertRaises(Hold):
            BoundedNonceIndex606(self.index_path,self.acceptor,self.trust,
                pub(self.acceptor),sha(tip),batch_size=1)

    def test_606_06_tampered_nonce_row_holds(self):
        _,_,_,_,tip=self.add_two()
        with sqlite3.connect(self.index_path) as db:
            db.execute("UPDATE nonce606 SET query_hash=? WHERE epoch=2",('f'*64,))
        with self.assertRaises(Hold):
            BoundedNonceIndex606(self.index_path,self.acceptor,self.trust,
                pub(self.acceptor),sha(tip),batch_size=1)

    def test_606_07_tampered_index_receipt_holds(self):
        _,_,_,_,tip=self.add_two()
        with sqlite3.connect(self.index_path) as db:
            db.execute("UPDATE epochs606 SET receipt=? WHERE ordinal=1",(b'{}',))
        with self.assertRaises(Hold):
            BoundedNonceIndex606(self.index_path,self.acceptor,self.trust,
                pub(self.acceptor),sha(tip),batch_size=1)

    def test_606_08_missing_605_epoch_receipt_holds(self):
        first=self.epochs.admit(self.bundle,ZERO)
        with self.assertRaises(Hold):
            self.index.admit(self.bundle,{},ZERO)

    def test_606_09_wrong_605_highwater_chain_holds(self):
        first=self.epochs.admit(self.bundle,ZERO)
        forged=type(first)(first)
        forged['body']={**first['body'],'previous_admission_tip':'f'*64}
        with self.assertRaises(Hold):
            self.index.admit(self.bundle,forged,ZERO)

    def test_606_10_wrong_batch_size_rejected(self):
        with self.assertRaises(Hold):
            BoundedNonceIndex606(self.index_path,self.acceptor,self.trust,
                pub(self.acceptor),batch_size=0)

    def test_606_11_precommit_exception_rolls_back_nonce_and_epoch(self):
        receipt=self.epochs.admit(self.bundle,ZERO)
        self.index.interrupt=lambda _:(_ for _ in ()).throw(RuntimeError('cut'))
        with self.assertRaises(RuntimeError):
            self.index.admit(self.bundle,receipt,ZERO)
        self.assertEqual(self.index.audit()['count'],0)
        with sqlite3.connect(self.index_path) as db:
            self.assertEqual(db.execute('SELECT COUNT(*) FROM nonce606').fetchone()[0],0)

    def test_606_12_posix_hard_exit_rolls_back_nonce_and_epoch(self):
        if not hasattr(os,'fork'):self.skipTest('POSIX required')
        receipt=self.epochs.admit(self.bundle,ZERO)
        pid=os.fork()
        if pid==0:
            self.index.interrupt=lambda _:os._exit(77)
            try:self.index.admit(self.bundle,receipt,ZERO)
            except BaseException:os._exit(99)
            os._exit(98)
        _,status=os.waitpid(pid,0)
        self.assertTrue(os.WIFEXITED(status))
        self.assertEqual(os.WEXITSTATUS(status),77)
        self.assertEqual(self.index.audit()['count'],0)
        with sqlite3.connect(self.index_path) as db:
            self.assertEqual(db.execute('SELECT COUNT(*) FROM nonce606').fetchone()[0],0)

    def test_606_13_replay_from_prior_epoch_rejected(self):
        first,index1,next_bundle,second,index2=self.add_two()
        replay=self.successor(self.bundle,replay=True)
        with self.assertRaises(Hold):
            self.index.admit(replay,second,sha(index2))

if __name__=='__main__':
    names=sorted(k for k in vars(NonceIndex606Tests) if k.startswith('test_606_'))
    outcome=unittest.TextTestRunner(verbosity=2).run(
        unittest.TestSuite(NonceIndex606Tests(n) for n in names))
    raise SystemExit(0 if outcome.wasSuccessful() else 1)
