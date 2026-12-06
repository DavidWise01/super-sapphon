"""SAPPHON-547 explicitly selected regression; avoids inherited mixin auto-discovery."""
import unittest
from test_live547 import Live547Tests
from test_epoch546 import Epoch546Tests
from test_live546 import LiveAdapter546Tests
from test_succession545 import Succession545Tests
from test_guard544 import Guard544Tests
suite=unittest.TestSuite()
for cls,prefix in [(Live547Tests,'test_'),(Epoch546Tests,'test_'),(LiveAdapter546Tests,'test_'),(Succession545Tests,'test_'),(Guard544Tests,'test_544_')]:
 for name in sorted(x for x in dir(cls) if x.startswith(prefix)):suite.addTest(cls(name))
result=unittest.TextTestRunner(verbosity=2).run(suite)
raise SystemExit(0 if result.wasSuccessful() else 1)