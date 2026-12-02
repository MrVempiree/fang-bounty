"""Local findings store (JSON file) with dedupe checking.

A finding is a duplicate when another stored finding has the same
asset, vulnerability class and endpoint (case-insensitive, endpoint
normalised — see :func:`_normalise_endpoint`).
"""

from __future__ import annotations

import json
import os
import re
import tempfile
from dataclasses import dataclass, field

from . import cvss as cvss_mod


def _normalise_endpoint(endpoint: str) -> str:
    """Normalise an endpoint for dedupe comparison.

    Lowercase, drop query string and fragment (they carry IDs, not
    endpoint identity), collapse repeated slashes, and drop a trailing
    slash — so ``/V1/Users/{id}/``, ``/v1/users/{id}`` and
    ``/v1/users/{id}?page=2`` all dedupe against each other.
    """
    value = endpoint.strip().lower()
    value = value.split("#", 1)[0].split("?", 1)[0]
    value = re.sub(r"/+", "/", value)
    if len(value) > 1:
        value = value.rstrip("/")
    return value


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
            _normalise_endpoint(self.endpoint),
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
        if not isinstance(data, dict):
            raise ValueError(f"finding must be an object, got {type(data).__name__}")
        try:
            finding_id = int(data.get("id", 0))
        except (TypeError, ValueError):
            raise ValueError(
                f"finding has a non-numeric id: {data.get('id')!r}"
            ) from None
        cvss_vector = str(data.get("cvss_vector", ""))
        if cvss_vector:
            try:
                cvss_mod.base_score(cvss_vector)
            except ValueError as exc:
                raise ValueError(f"finding has an invalid CVSS vector: {exc}") from exc
        return cls(
            asset=str(data.get("asset", "")),
            vuln_class=str(data.get("vuln_class", data.get("class", ""))),
            endpoint=str(data.get("endpoint", "")),
            title=str(data.get("title", "")),
            severity=str(data.get("severity", "")),
            cvss_vector=cvss_vector,
            steps=str(data.get("steps", "")),
            impact=str(data.get("impact", "")),
            remediation=str(data.get("remediation", "")),
            id=finding_id,
        )


@dataclass
class FindingsStore:
    path: str
    findings: list[Finding] = field(default_factory=list)

    @classmethod
    def load(cls, path: str) -> "FindingsStore":
        """Load the store, validating its shape.

        A corrupt file, a non-object top level, a non-list ``findings``
        value, or a finding with a non-numeric id / invalid CVSS vector
        raises ValueError with a clear message (the CLI turns that into
        ``error: ...`` + exit 2) instead of crashing on a raw traceback
        or silently loading garbage.
        """
        store = cls(path=path)
        if os.path.exists(path):
            try:
                with open(path, encoding="utf-8") as fh:
                    data = json.load(fh)
            except (OSError, json.JSONDecodeError) as exc:
                raise ValueError(f"findings file {path} is unreadable: {exc}") from exc
            if not isinstance(data, dict) or not isinstance(data.get("findings"), list):
                raise ValueError(
                    f"findings file {path} is invalid: expected an object with a 'findings' list"
                )
            try:
                store.findings = [Finding.from_dict(f) for f in data["findings"]]
            except ValueError as exc:
                raise ValueError(f"findings file {path} is invalid: {exc}") from exc
        return store

    def save(self) -> None:
        """Write the store atomically: temp file in the same directory,
        then rename over the old file, so a crash mid-write cannot leave
        a half-written findings.json behind."""
        directory = os.path.dirname(os.path.abspath(self.path))
        fd, tmp_path = tempfile.mkstemp(prefix=".findings-", suffix=".tmp", dir=directory)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump({"findings": [f.to_dict() for f in self.findings]}, fh, indent=2)
            os.replace(tmp_path, self.path)
        except BaseException:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass
            raise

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
        identical asset+class+endpoint entry already exists. A non-empty
        CVSS vector is validated first — an invalid vector is rejected
        here (ValueError) instead of being stored and crashing the
        report renderer later.
        """
        if finding.cvss_vector:
            try:
                cvss_mod.base_score(finding.cvss_vector)
            except ValueError as exc:
                raise ValueError(f"invalid CVSS vector: {exc}") from exc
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
