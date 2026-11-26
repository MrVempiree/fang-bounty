"""Local findings store (JSON file) with dedupe checking.

A finding is a duplicate when another stored finding has the same
asset, vulnerability class and endpoint (case-insensitive).
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field


@dataclass
class Finding:
    asset: str
    vuln_class: str
    endpoint: str
    title: str = ""
    severity: str = ""
    cvss_vector: str = ""
    steps: str = ""
    impact: str = ""
    remediation: str = ""
    id: int = 0

    def dedupe_key(self) -> tuple[str, str, str]:
        return (
            self.asset.strip().lower(),
            self.vuln_class.strip().lower(),
            self.endpoint.strip().lower(),
        )

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "asset": self.asset,
            "vuln_class": self.vuln_class,
            "endpoint": self.endpoint,
            "title": self.title,
            "severity": self.severity,
            "cvss_vector": self.cvss_vector,
            "steps": self.steps,
            "impact": self.impact,
            "remediation": self.remediation,
        }

    @classmethod
    def from_dict(cls, data: dict) -> "Finding":
        return cls(
            asset=str(data.get("asset", "")),
            vuln_class=str(data.get("vuln_class", data.get("class", ""))),
            endpoint=str(data.get("endpoint", "")),
            title=str(data.get("title", "")),
            severity=str(data.get("severity", "")),
            cvss_vector=str(data.get("cvss_vector", "")),
            steps=str(data.get("steps", "")),
            impact=str(data.get("impact", "")),
            remediation=str(data.get("remediation", "")),
            id=int(data.get("id", 0)),
        )


@dataclass
class FindingsStore:
    path: str
    findings: list[Finding] = field(default_factory=list)

    @classmethod
    def load(cls, path: str) -> "FindingsStore":
        store = cls(path=path)
        if os.path.exists(path):
            with open(path, encoding="utf-8") as fh:
                data = json.load(fh)
            store.findings = [Finding.from_dict(f) for f in data.get("findings", [])]
        return store

    def save(self) -> None:
        with open(self.path, "w", encoding="utf-8") as fh:
            json.dump({"findings": [f.to_dict() for f in self.findings]}, fh, indent=2)

    def find_duplicate(self, candidate: Finding) -> Finding | None:
        """Return an existing finding with the same dedupe key, if any."""
        key = candidate.dedupe_key()
        for existing in self.findings:
            if existing.dedupe_key() == key:
                return existing
        return None

    def is_duplicate(self, asset: str, vuln_class: str, endpoint: str) -> bool:
        probe = Finding(asset=asset, vuln_class=vuln_class, endpoint=endpoint)
        return self.find_duplicate(probe) is not None

    def add(self, finding: Finding) -> tuple[Finding, Finding | None]:
        """Add *finding*; return (stored, duplicate_or_None).

        The finding is always stored; the second element warns when an
        identical asset+class+endpoint entry already exists.
        """
        duplicate = self.find_duplicate(finding)
        finding.id = max((f.id for f in self.findings), default=0) + 1
        self.findings.append(finding)
        self.save()
        return finding, duplicate

    def get(self, finding_id: int) -> Finding | None:
        for finding in self.findings:
            if finding.id == finding_id:
                return finding
        return None
