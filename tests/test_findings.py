import json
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

    def test_dedupe_normalises_endpoint_case_slashes_and_query(self):
        # "/V1/Users/{id}/", "/v1/users/{id}" and "/v1/users/{id}?page=2"
        # are the same endpoint for dedupe purposes.
        self.store.add(self._finding())
        for variant in ("/V1/Users/{id}/", "/v1/users/{id}?page=2", "/v1//users/{id}"):
            self.assertTrue(
                self.store.is_duplicate("api.example.com", "IDOR", variant),
                f"{variant} should dedupe",
            )

    def test_load_rejects_corrupt_and_malformed_stores(self):
        for bad in (
            "{not json",
            '["not", "an", "object"]',
            '{"findings": "not-a-list"}',
            '{"findings": [{"id": "abc"}]}',
            '{"findings": ["not-an-object"]}',
            '{"findings": [{"id": 1, "cvss_vector": "not-a-vector"}]}',
        ):
            with open(self.path, "w", encoding="utf-8") as fh:
                fh.write(bad)
            with self.assertRaises(ValueError, msg=f"should reject: {bad}"):
                FindingsStore.load(self.path)

    def test_save_is_atomic_and_leaves_no_temp_files(self):
        self.store.add(self._finding())
        leftovers = [f for f in os.listdir(self.tmp.name) if f.startswith(".findings-")]
        self.assertEqual(leftovers, [])
        with open(self.path, encoding="utf-8") as fh:
            data = json.load(fh)
        self.assertEqual(len(data["findings"]), 1)

    def test_add_rejects_invalid_cvss_vector_without_storing(self):
        with self.assertRaises(ValueError):
            self.store.add(self._finding(cvss_vector="CVSS:3.1/AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"))
        self.assertEqual(len(self.store.findings), 0)
        # A valid vector still stores fine.
        stored, _ = self.store.add(
            self._finding(cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
        )
        self.assertEqual(stored.id, 1)


if __name__ == "__main__":
    unittest.main()
