"""Apply the example CI policy to one local scan and triage file."""

import sys
from datetime import datetime, timezone
from pathlib import Path

from vexcalibur import api


def policy(result: api.ReconciliationResult) -> int:
    """Report both counts even when the pending-review check takes precedence."""
    affected = result.reviewed_by_state.get("exploitable", 0)
    print(f"Pending: {result.review_count}, exploitable: {affected}")
    if result.coverage is not api.ScanCoverage.COMPLETE:
        return 1
    if result.needs_review:
        return 2
    return 3 if affected else 0


def main() -> int:
    """Read the private input files from the job's working directory."""
    try:
        scan = api.parse_scan_result(Path("scan.json").read_bytes())
        result = api.reconcile_matches(
            tuple((m.id, m.purl) for m in scan.matches),
            triage_path=Path("triage.json"),
            coverage=api.ScanCoverage.COMPLETE if scan.complete else api.ScanCoverage.INCOMPLETE,
            as_of=datetime.now(timezone.utc).date(),
        )
    except (api.ScanResultParseError, api.ReconciliationError, OSError):
        print("Cannot read or reconcile the scan and decisions.", file=sys.stderr)
        return 1
    return policy(result)


if __name__ == "__main__":
    raise SystemExit(main())
