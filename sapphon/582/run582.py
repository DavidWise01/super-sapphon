import sys,unittest
from test_nonce582 import Nonce582Tests
names=sorted(n for n in vars(Nonce582Tests) if n.startswith('test_'))
if len(sys.argv)>1:names=names[int(sys.argv[1]):int(sys.argv[2])]
print('SAPPHON-582 selected:',len(names),flush=True)
result=unittest.TextTestRunner(verbosity=2).run(unittest.TestSuite(Nonce582Tests(n) for n in names))
raise SystemExit(not result.wasSuccessful())
