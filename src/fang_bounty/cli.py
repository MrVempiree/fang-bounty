"""fang-bounty command line interface.

Offline only: no network calls, no scanning, no payloads.
Use only within an authorized program scope.
"""

from __future__ import annotations

import argparse
import sys

from . import cvss as cvss_mod
from . import gate as gate_mod
from .findings import Finding, FindingsStore
from .report import render_report
from .scope import load_scope

DEFAULT_STORE = "findings.json"


def _cmd_scope_check(args: argparse.Namespace) -> int:
    scope = load_scope(args.scope_file)
    inside = scope.is_in_scope(args.target)
    print(f"{args.target}: {'IN SCOPE' if inside else 'OUT OF SCOPE'}")
    return 0 if inside else 1


def _cmd_add_finding(args: argparse.Namespace) -> int:
    store = FindingsStore.load(args.store)
    finding = Finding(
        asset=args.asset,
        vuln_class=args.vuln_class,
        endpoint=args.endpoint,
        title=args.title or "",
        severity=args.severity or "",
        cvss_vector=args.cvss_vector or "",
        steps=args.steps or "",
        impact=args.impact or "",
        remediation=args.remediation or "",
    )
    stored, duplicate = store.add(finding)
    print(f"Added finding #{stored.id} to {args.store}")
    if duplicate is not None:
        print(
            f"WARNING: duplicate of finding #{duplicate.id} "
            "(same asset + class + endpoint)"
        )
    return 0


def _cmd_dedupe(args: argparse.Namespace) -> int:
    store = FindingsStore.load(args.store)
    duplicate = store.is_duplicate(args.asset, args.vuln_class, args.endpoint)
    print("DUPLICATE" if duplicate else "NOT A DUPLICATE")
    return 1 if duplicate else 0


def _cmd_cvss(args: argparse.Namespace) -> int:
    score = cvss_mod.base_score(args.vector)
    print(f"{score:.1f} ({cvss_mod.severity(score)})")
    return 0


def _cmd_report(args: argparse.Namespace) -> int:
    store = FindingsStore.load(args.store)
    finding = store.get(args.id)
    if finding is None:
        print(f"No finding with id {args.id}", file=sys.stderr)
        return 1
    text = render_report(finding)
    if args.output:
        try:
            with open(args.output, "w", encoding="utf-8") as fh:
                fh.write(text)
        except OSError as exc:
            print(f"error: cannot write report to {args.output}: {exc}", file=sys.stderr)
            return 1
        print(f"Report written to {args.output}")
    else:
        print(text)
    return 0


def _cmd_gate(args: argparse.Namespace) -> int:
    for i, question in enumerate(gate_mod.checklist(), start=1):
        print(f"{i}. {question}")
    if args.answers:
        answers = gate_mod.parse_answers(args.answers)
        passed = gate_mod.evaluate(answers)
        print("GATE: PASS — ready to submit" if passed else "GATE: FAIL — do not submit yet")
        return 0 if passed else 1
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="fang-bounty",
        description=(
            "Offline bug-bounty workflow toolkit. "
            "Use only within an authorized program scope."
        ),
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("scope-check", help="Check whether a target is in scope")
    p.add_argument("scope_file")
    p.add_argument("target")
    p.set_defaults(func=_cmd_scope_check)

    p = sub.add_parser("add-finding", help="Add a finding to the local store")
    p.add_argument("--store", default=DEFAULT_STORE)
    p.add_argument("--asset", required=True)
    p.add_argument("--class", dest="vuln_class", required=True)
    p.add_argument("--endpoint", required=True)
    p.add_argument("--title")
    p.add_argument("--severity")
    p.add_argument("--cvss-vector")
    p.add_argument("--steps")
    p.add_argument("--impact")
    p.add_argument("--remediation")
    p.set_defaults(func=_cmd_add_finding)

    p = sub.add_parser("dedupe", help="Check a candidate against the store")
    p.add_argument("--store", default=DEFAULT_STORE)
    p.add_argument("--asset", required=True)
    p.add_argument("--class", dest="vuln_class", required=True)
    p.add_argument("--endpoint", required=True)
    p.set_defaults(func=_cmd_dedupe)

    p = sub.add_parser("cvss", help="Score a CVSS 3.1 vector")
    p.add_argument("vector")
    p.set_defaults(func=_cmd_cvss)

    p = sub.add_parser("report", help="Generate a Markdown report")
    p.add_argument("--store", default=DEFAULT_STORE)
    p.add_argument("--id", type=int, required=True)
    p.add_argument("--output")
    p.set_defaults(func=_cmd_report)

    p = sub.add_parser("gate", help="Run the 7-question pre-submission gate")
    p.add_argument("--answers", help="Seven y/n answers, e.g. 'y y y y y y y'")
    p.set_defaults(func=_cmd_gate)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except (ValueError, FileNotFoundError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
