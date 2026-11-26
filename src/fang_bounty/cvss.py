"""CVSS 3.1 base-score calculator (offline, stdlib only)."""

from __future__ import annotations

import math

_AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
_AC = {"L": 0.77, "H": 0.44}
_PR_U = {"N": 0.85, "L": 0.62, "H": 0.27}
_PR_C = {"N": 0.85, "L": 0.68, "H": 0.5}
_UI = {"N": 0.85, "R": 0.62}
_CIA = {"N": 0.0, "L": 0.22, "H": 0.56}

_REQUIRED = ("AV", "AC", "PR", "UI", "S", "C", "I", "A")


def parse_vector(vector: str) -> dict[str, str]:
    """Parse a CVSS:3.1 vector string into a metric dict."""
    vector = vector.strip()
    if vector.upper().startswith("CVSS:3.1/"):
        vector = vector[len("CVSS:3.1/"):]
    metrics: dict[str, str] = {}
    for part in vector.split("/"):
        if not part:
            continue
        key, sep, value = part.partition(":")
        if not sep:
            raise ValueError(f"invalid vector segment: {part!r}")
        metrics[key.strip().upper()] = value.strip().upper()
    missing = [m for m in _REQUIRED if m not in metrics]
    if missing:
        raise ValueError(f"vector missing metrics: {', '.join(missing)}")
    return metrics


def _round_up(value: float) -> float:
    """CVSS round-up: smallest 1-decimal number >= value (5-dp precision)."""
    int_input = int(round(value * 100000))
    if int_input % 10000 == 0:
        return int_input / 100000.0
    return (math.floor(int_input / 10000) + 1) / 10.0


def base_score(vector: str) -> float:
    """Return the CVSS 3.1 base score for *vector*."""
    m = parse_vector(vector)
    try:
        av = _AV[m["AV"]]
        ac = _AC[m["AC"]]
        ui = _UI[m["UI"]]
        c, i, a = _CIA[m["C"]], _CIA[m["I"]], _CIA[m["A"]]
    except KeyError as exc:
        raise ValueError(f"invalid metric value: {exc}") from exc
    scope_changed = m["S"] == "C"
    if m["S"] not in ("U", "C"):
        raise ValueError("S must be U or C")
    pr = (_PR_C if scope_changed else _PR_U).get(m["PR"])
    if pr is None:
        raise ValueError(f"invalid PR value: {m['PR']}")

    iss = 1 - ((1 - c) * (1 - i) * (1 - a))
    if scope_changed:
        impact = 7.52 * (iss - 0.029) - 3.25 * ((iss - 0.02) ** 15)
    else:
        impact = 6.42 * iss
    exploitability = 8.22 * av * ac * pr * ui

    if impact <= 0:
        return 0.0
    if scope_changed:
        return _round_up(min(1.08 * (impact + exploitability), 10))
    return _round_up(min(impact + exploitability, 10))


def severity(score: float) -> str:
    """Map a base score to its qualitative severity rating."""
    if score == 0.0:
        return "None"
    if score < 4.0:
        return "Low"
    if score < 7.0:
        return "Medium"
    if score < 9.0:
        return "High"
    return "Critical"
