import unittest
from app import collect, connect

class CollectTest(unittest.TestCase):
    def setUp(self):
        self.db = connect(":memory:")
        self.ok = {"consent": True, "event": "page_view", "session": "a1", "channel": "google"}

    def test_consent_required(self):
        self.assertFalse(collect(self.db, {**self.ok, "consent": False}))

    def test_deduplicates(self):
        self.assertTrue(collect(self.db, self.ok))
        self.assertFalse(collect(self.db, self.ok))

    def test_rejects_bad_input(self):
        self.assertFalse(collect(self.db, {**self.ok, "channel": "<script>"}))
        self.assertFalse(collect(self.db, {**self.ok, "event": "x"}))

if __name__ == "__main__":
    unittest.main()
