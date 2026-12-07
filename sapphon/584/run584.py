import sys,unittest
from test_recovery584 import Recovery584Tests
names=sorted(n for n in vars(Recovery584Tests) if n.startswith('test_'))
a=int(sys.argv[1]) if len(sys.argv)>1 else 0
b=int(sys.argv[2]) if len(sys.argv)>2 else len(names)
suite=unittest.TestSuite(Recovery584Tests(n) for n in names[a:b])
r=unittest.TextTestRunner(verbosity=2).run(suite)
raise SystemExit(not r.wasSuccessful())
