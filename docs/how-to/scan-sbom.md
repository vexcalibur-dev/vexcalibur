# Scan an SBOM for advisory matches

Use `scan` to see which installed packages match advisories before you
decide whether they affect your application. You don't need VEX metadata.
A match alone doesn't establish exploitability.

Run these Bash examples from the checkout root with uv and Python 3.14.
Setup may download dependencies. The scans use local fixtures and send
no inventory over the network.

## Check the table

```bash
uv sync --frozen
uv run --frozen vexcalibur scan tests/fixtures/sbom/spdx2-json-simple.json \
  --offline --findings-file tests/fixtures/findings/spdx2-input-findings.json
```

Expect two scanned packages, none skipped and one match: the example
finding `CVE-2026-0001` for `pkg:pypi/django@1.2`. The findings file names Django
by its SPDX reference. It says nothing about minimist, so complete coverage
here doesn't mean minimist is free of vulnerabilities.

For your own SBOM, supply findings that use its component references.
To look up advisories instead, replace **both** local source options with
`--osv-url` and your private mirror's base URL. See the
{ref}`scan reference <scan-cli>` for GitHub input,
public OSV consent and output limits.

## Read matches in Python

```bash
uv run --frozen python - <<'PY'
from pathlib import Path
from vexcalibur.api import scan_sbom

fixtures = Path("tests/fixtures")
result = scan_sbom(
    input_file=fixtures / "sbom/spdx2-json-simple.json",
    findings_file=fixtures / "findings/spdx2-input-findings.json",
    offline=True,
)
if not result.complete:
    raise SystemExit(f"Incomplete scan: {len(result.skipped)} skipped")
for match in result.matches:
    print(match.component_ref, match.purl, match.id)
PY
```

The single line starts with `SPDXRef-django`. Keep that reference when
grouping results: two components can match the same advisory.

## Check JSON in CI

This job requires complete coverage but leaves advisory review to a
separate step. It removes the private report on exit because the report
can identify packages and mirror URLs.

```bash
set -eu
umask 077
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
export SCAN_FILE="$work/scan.json"
uv sync --frozen
status=0
uv run --frozen vexcalibur scan tests/fixtures/sbom/spdx2-json-simple.json \
  --offline --findings-file tests/fixtures/findings/spdx2-input-findings.json \
  --format json >"$SCAN_FILE" || status=$?
case "$status" in
  0|3) ;;
  *) exit "$status" ;;
esac
uv run --frozen python - <<'PY'
import os
from pathlib import Path
from vexcalibur.api import parse_scan_result

result = parse_scan_result(Path(os.environ["SCAN_FILE"]).read_bytes())
if not result.complete:
    raise SystemExit(f"Incomplete scan: {len(result.skipped)} skipped")
print(f"Scanned: {result.scanned_count}, matches: {len(result.matches)}")
PY
exit "$status"
```

Expect `Scanned: 2, matches: 1` and exit status 0. To reject matches as
well, add `if result.matches: raise SystemExit("Review advisory matches")`
after the coverage check. That policy fails on the example fixture.
For incomplete coverage, inspect `skipped` in the JSON and restore the
missing package URLs or versions in the inventory before you rerun the job.
