import unittest
from validation import evaluate
class TestSecurityBoundaries(unittest.TestCase):
    def test_capacity_concurrency_and_expiry(self):
        r=evaluate();self.assertTrue(r['all_passed'],r['checks']);self.assertEqual(r['accepted_duplicates_including_original'],1)
