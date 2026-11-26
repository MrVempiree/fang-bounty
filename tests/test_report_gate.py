import unittest

from fang_bounty import gate
from fang_bounty.findings import Finding
from fang_bounty.report import render_report


class TestReport(unittest.TestCase):
    def test_report_contains_core_sections(self):
        finding = Finding(
            asset="api.example.com",
            vuln_class="IDOR",
            endpoint="/v1/users/{id}",
            title="IDOR allows reading other users' profiles",
            cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
            steps="1. Log in as user A.\n2. Request user B's id.",
            impact="An attacker can read other users' profile data.",
            remediation="Enforce per-object authorization checks.",
        )
        text = render_report(finding)
        self.assertIn("# IDOR allows reading other users' profiles", text)
        self.assertIn("**Severity:** Medium", text)
        self.assertIn("5.3", text)
        self.assertIn("## Steps to reproduce", text)
        self.assertIn("## Remediation", text)
        self.assertIn("authorized bug-bounty program", text)


class TestGate(unittest.TestCase):
    def test_checklist_has_seven_questions(self):
        self.assertEqual(len(gate.checklist()), 7)

    def test_all_yes_passes(self):
        self.assertTrue(gate.evaluate(gate.parse_answers("y y y y y y y")))

    def test_any_no_fails(self):
        self.assertFalse(gate.evaluate(gate.parse_answers("y y n y y y y")))

    def test_wrong_answer_count_raises(self):
        with self.assertRaises(ValueError):
            gate.evaluate([True, True])


if __name__ == "__main__":
    unittest.main()
