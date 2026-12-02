import os
import tempfile
import unittest

from fang_bounty import gate
from fang_bounty.cli import main as cli_main
from fang_bounty.findings import Finding, FindingsStore
from fang_bounty.report import render_report


class TestCliReportOutput(unittest.TestCase):
    def test_report_to_unwritable_output_returns_1_not_a_traceback(self):
        # Regression: an OSError writing --output escaped as a traceback.
        with tempfile.TemporaryDirectory() as tmp:
            store_path = os.path.join(tmp, "findings.json")
            store = FindingsStore.load(store_path)
            store.add(Finding(asset="api.example.com", vuln_class="IDOR",
                              endpoint="/v1/users/{id}", title="t"))
            # --output points at a directory: open() raises IsADirectoryError.
            code = cli_main(["report", "--store", store_path, "--id", "1",
                             "--output", tmp])
            self.assertEqual(code, 1)

    def test_add_finding_with_invalid_cvss_vector_exits_2(self):
        with tempfile.TemporaryDirectory() as tmp:
            store_path = os.path.join(tmp, "findings.json")
            code = cli_main([
                "add-finding", "--store", store_path,
                "--asset", "api.example.com", "--class", "IDOR",
                "--endpoint", "/v1/users/{id}",
                "--cvss-vector", "CVSS:3.1/AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            ])
            self.assertEqual(code, 2)
            self.assertFalse(os.path.exists(store_path))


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

    def test_shipped_example_store_renders(self):
        """The example the README points at (examples/findings.json)
        must exist, load, and render — it used to be missing entirely."""
        here = os.path.dirname(__file__)
        store = FindingsStore.load(
            os.path.join(here, "..", "examples", "findings.json"))
        finding = store.get(1)
        self.assertIsNotNone(finding)
        text = render_report(finding)
        self.assertIn("# IDOR allows reading other users' profiles", text)
        self.assertIn("**Severity:** Medium", text)
        self.assertIn("5.3", text)
        self.assertTrue(store.is_duplicate(
            "api.example.com", "IDOR", "/v1/users/{id}"))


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
