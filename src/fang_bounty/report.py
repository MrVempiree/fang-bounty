"""Markdown report template generator."""

from __future__ import annotations

from . import cvss as cvss_mod
from .findings import Finding

AUTHORIZED_NOTE = (
    "This report was prepared for an authorized bug-bounty program. "
    "Testing was performed only within the program's published scope."
)


def render_report(finding: Finding) -> str:
    """Render a Markdown report for *finding*."""
    title = finding.title or f"{finding.vuln_class} on {finding.asset}"
    severity = finding.severity
    score_line = ""
    if finding.cvss_vector:
        score = cvss_mod.base_score(finding.cvss_vector)
        severity = severity or cvss_mod.severity(score)
        score_line = f"\n- **CVSS 3.1:** {score:.1f} ({finding.cvss_vector})"
    severity = severity or "Not rated"

    return f"""# {title}

- **Asset:** {finding.asset}
- **Endpoint:** {finding.endpoint}
- **Vulnerability class:** {finding.vuln_class}
- **Severity:** {severity}{score_line}

## Summary

{finding.impact or "_Describe the issue and its impact here._"}

## Steps to reproduce

{finding.steps or "_List the minimal steps needed to reproduce the issue._"}

## Impact

{finding.impact or "_Explain what an attacker could achieve._"}

## Remediation

{finding.remediation or "_Suggest a fix._"}

---

_{AUTHORIZED_NOTE}_
"""
