import os
import tempfile
import unittest

from fang_bounty.findings import Finding, FindingsStore


class TestFindingsStore(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = os.path.join(self.tmp.name, "findings.json")
        self.store = FindingsStore.load(self.path)

    def tearDown(self):
        self.tmp.cleanup()

    def _finding(self, **kw):
        base = dict(
            asset="api.example.com",
            vuln_class="IDOR",
            endpoint="/v1/users/{id}",
            title="IDOR in user endpoint",
        )
        base.update(kw)
        return Finding(**base)

    def test_add_and_reload(self):
        stored, duplicate = self.store.add(self._finding())
        self.assertIsNone(duplicate)
        self.assertEqual(stored.id, 1)
        reloaded = FindingsStore.load(self.path)
        self.assertEqual(len(reloaded.findings), 1)
        self.assertEqual(reloaded.get(1).title, "IDOR in user endpoint")

    def test_duplicate_detected_case_insensitive(self):
        self.store.add(self._finding())
        _, duplicate = self.store.add(
            self._finding(asset="API.EXAMPLE.COM", vuln_class="idor")
        )
        self.assertIsNotNone(duplicate)
        self.assertTrue(
            self.store.is_duplicate("api.example.com", "IDOR", "/v1/users/{id}")
        )

    def test_different_endpoint_not_duplicate(self):
        self.store.add(self._finding())
        self.assertFalse(
            self.store.is_duplicate("api.example.com", "IDOR", "/v1/orders/{id}")
        )


if __name__ == "__main__":
    unittest.main()
