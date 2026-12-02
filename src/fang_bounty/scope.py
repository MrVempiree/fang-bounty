"""Scope file parsing and in-scope checking.

A scope file lists in-scope assets and exclusions. Two formats are
supported:

JSON::

    {"assets": ["*.example.com", "api.example.com"],
     "exclusions": ["admin.example.com"]}

Simple YAML-like text::

    assets:
      - *.example.com
      - api.example.com
    exclusions:
      - admin.example.com

Asset patterns may use ``*`` wildcards (fnmatch style). Exclusions
always win over assets.
"""

from __future__ import annotations

import fnmatch
import json
from dataclasses import dataclass, field
from urllib.parse import urlparse


@dataclass
class Scope:
    assets: list[str] = field(default_factory=list)
    exclusions: list[str] = field(default_factory=list)

    def is_in_scope(self, target: str) -> bool:
        """Return True when *target* matches an asset and no exclusion."""
        host = _host_of(target)
        if any(fnmatch.fnmatchcase(host, pat.lower()) for pat in self.exclusions):
            return False
        return any(fnmatch.fnmatchcase(host, pat.lower()) for pat in self.assets)


def _host_of(target: str) -> str:
    target = target.strip().lower()
    if "://" in target:
        host = urlparse(target).hostname or target
    else:
        host = target.split("/")[0].split(":")[0]
    return host


def _as_list(value) -> list[str]:
    """One JSON value -> a list of asset/exclusion strings.

    A bare string is a single asset: iterating it directly would split
    it into characters (``"*.example.com"`` -> ``"*", ".", "e", ...``),
    which matched nothing and silently emptied the scope.
    """
    if value is None:
        return []
    if isinstance(value, str):
        return [value] if value else []
    if isinstance(value, list):
        return [str(v) for v in value]
    return [str(value)]


def parse_scope(text: str) -> Scope:
    """Parse scope *text* (JSON or YAML-like) into a :class:`Scope`."""
    text = text.strip()
    if not text:
        return Scope()
    if text.startswith("{") or text.startswith("["):
        data = json.loads(text)
        if not isinstance(data, dict):
            raise ValueError("scope JSON must be an object with assets/exclusions")
        return Scope(
            assets=_as_list(data.get("assets", [])),
            exclusions=_as_list(data.get("exclusions", [])),
        )
    return _parse_yaml_like(text)


def _parse_yaml_like(text: str) -> Scope:
    scope = Scope()
    section: str | None = None
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.endswith(":") and not line.startswith("-"):
            section = line[:-1].strip().lower()
            continue
        if line.startswith("-") and section in ("assets", "exclusions"):
            value = line[1:].strip().strip("'\"")
            if value:
                getattr(scope, section).append(value)
            continue
        if ":" in line:  # inline "assets: a, b" form
            key, _, rest = line.partition(":")
            key = key.strip().lower()
            if key in ("assets", "exclusions"):
                values = [v.strip().strip("'\"") for v in rest.split(",") if v.strip()]
                getattr(scope, key).extend(values)
    return scope


def load_scope(path: str) -> Scope:
    with open(path, encoding="utf-8") as fh:
        return parse_scope(fh.read())
