import unittest
from main import sign,Receiver
class TestSecurity(unittest.TestCase):
    def setUp(self): self.k=b'unit-test-only-key';self.r=Receiver({'d':self.k});self.m=sign('d',{'v':1},self.k,100)
    def test_valid_and_replay(self): self.assertTrue(self.r.verify(self.m,100));self.assertFalse(self.r.verify(self.m,100))
    def test_tamper(self): self.assertFalse(self.r.verify({**self.m,'payload':{'v':2}},100))
    def test_stale(self): self.assertFalse(self.r.verify(self.m,161))
    def test_unknown(self): self.assertFalse(self.r.verify(sign('unknown',{},self.k,100),100))
    def test_malformed(self): self.assertFalse(self.r.verify({'device':'d'},100))
