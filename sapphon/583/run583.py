import unittest,sys
from test_atomic583 import Atomic583Tests
names=sorted(n for n in vars(Atomic583Tests) if n.startswith('test_'))
start=int(sys.argv[1]) if len(sys.argv)>1 else 0
end=int(sys.argv[2]) if len(sys.argv)>2 else len(names)
suite=unittest.TestSuite(Atomic583Tests(n) for n in names[start:end])
r=unittest.TextTestRunner(verbosity=2).run(suite)
raise SystemExit(not r.wasSuccessful())
