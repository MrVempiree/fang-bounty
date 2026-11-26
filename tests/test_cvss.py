import unittest

from fang_bounty.cvss import base_score, severity


class TestCvss(unittest.TestCase):
    def test_critical_9_8(self):
        vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
        self.assertEqual(base_score(vector), 9.8)
        self.assertEqual(severity(9.8), "Critical")

    def test_medium_5_3(self):
        vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"
        self.assertEqual(base_score(vector), 5.3)
        self.assertEqual(severity(5.3), "Medium")

    def test_none_0_0(self):
        vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N"
        self.assertEqual(base_score(vector), 0.0)
        self.assertEqual(severity(0.0), "None")

    def test_scope_changed(self):
        # Known vector: reflected XSS style, S:C -> 6.1
        vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"
        self.assertEqual(base_score(vector), 6.1)

    def test_invalid_vector_raises(self):
        with self.assertRaises(ValueError):
            base_score("CVSS:3.1/AV:N/AC:L")


if __name__ == "__main__":
    unittest.main()
