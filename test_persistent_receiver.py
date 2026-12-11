import tempfile,unittest
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor
from main import sign
from persistent_receiver import PersistentReceiver
class TestPersistence(unittest.TestCase):
    def test_restart_and_rollback(self):
        with tempfile.TemporaryDirectory() as d:
            f=Path(d)/"replay.sqlite3";keys={"d":b"test-only-key"}
            a=PersistentReceiver(f,keys,window=10)
            msg=sign("d",{},keys["d"],100)
            self.assertTrue(a.verify(msg,100))
            b=PersistentReceiver(f,keys,window=10)
            self.assertFalse(b.verify(msg,100))
            self.assertFalse(b.verify(sign("d",{},keys["d"],99),99))
            self.assertTrue(b.verify(sign("d",{},keys["d"],111),111))
    def test_atomic_claim(self):
        with tempfile.TemporaryDirectory() as d:
            f=Path(d)/"replay.sqlite3";keys={"d":b"test-only-key"}
            receivers=[PersistentReceiver(f,keys) for _ in range(8)]
            msg=sign("d",{},keys["d"],100)
            with ThreadPoolExecutor(max_workers=8) as p:
                self.assertEqual(sum(p.map(lambda r:r.verify(msg,100),receivers)),1)
