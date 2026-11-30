# 🦇 fang-bounty

**Offline bug-bounty workflow toolkit — scope checks, dedupe, CVSS scoring and report drafting, all on your own machine.**

> ⚠️ **Authorized use only.** fang-bounty is a bookkeeping tool for bug-bounty research. Use it only within the published scope of a program you are authorized to test. It makes **zero network calls** — no scanning, no payloads, no requests of any kind.

## Workflow

1. **Scope** — write your program's scope file, check every target before you touch it.
2. **Findings** — log each finding locally; duplicates (same asset + class + endpoint) are flagged instantly.
3. **Score** — turn a CVSS 3.1 vector into a base score and severity.
4. **Report** — generate a clean Markdown report from a stored finding.
5. **Gate** — run the 7-question pre-submission checklist before you submit anything.

## Install

```bash
pip install .
```

Or run straight from the source tree:

```bash
PYTHONPATH=src python -m fang_bounty --help
```

## Commands

```bash
# Is this target in scope?
fang-bounty scope-check examples/scope.txt https://api.example.com/v1/users

# Log a finding (warns on duplicates)
fang-bounty add-finding --asset api.example.com --class IDOR \
  --endpoint "/v1/users/{id}" --title "IDOR allows reading other users' profiles" \
  --cvss-vector "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"

# Check a candidate before writing it up
fang-bounty dedupe --asset api.example.com --class IDOR --endpoint "/v1/users/{id}"

# Score a vector
fang-bounty cvss "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
# -> 9.8 (Critical)

# Generate a Markdown report
# (an example store ships in examples/findings.json — try it as-is)
fang-bounty report --store examples/findings.json --id 1 --output report.md

# Run the 7-question gate
fang-bounty gate --answers "y y y y y y y"
```

## Scope file format

JSON or a simple YAML-like text format (see `examples/scope.txt`):

```text
assets:
  - *.example.com
  - api.example.com
exclusions:
  - admin.example.com
```

Exclusions always win over assets. Wildcards (`*`) are supported.

## Tests

```bash
PYTHONPATH=src python -m unittest discover -s tests
```

## License

MIT — see [LICENSE](LICENSE). Built by Lavish Gangwar.
