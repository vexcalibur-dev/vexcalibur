"""Offline reconciliation of a saved scan with reviewed decisions."""

from datetime import date, datetime, timezone
from enum import Enum
from pathlib import Path
from typing import Annotated

import typer

from vexcalibur.input_file import BoundedFileReadError, read_bounded_regular_file
from vexcalibur.reconciliation import ReconciliationError, ScanCoverage, reconcile_matches
from vexcalibur.scan_result import MAX_SCAN_RESULT_BYTES, ScanResultParseError, parse_scan_result


class ReconciliationFormat(str, Enum):
    SUMMARY = "summary"
    JSON = "json"


def _review_date(value: str | None) -> date:
    if value is None:
        return datetime.now(timezone.utc).date()
    message = "--as-of must be a calendar date in YYYY-MM-DD format"
    try:
        day = date.fromisoformat(value)
    except ValueError:
        raise ReconciliationError(message) from None
    if day.isoformat() != value:
        raise ReconciliationError(message)
    return day


def reconcile(
    scan_file: Annotated[Path, typer.Argument(help="JSON report from vexcalibur scan.")],
    triage: Annotated[Path, typer.Option("--triage", help="Reviewed decisions in JSON.")],
    as_of: Annotated[
        str | None, typer.Option(help="Review date (YYYY-MM-DD); defaults to UTC today.")
    ] = None,
    output_format: Annotated[
        ReconciliationFormat, typer.Option("--format")
    ] = ReconciliationFormat.SUMMARY,
) -> None:
    """Compare a saved scan with local decisions without contacting a provider."""
    try:
        day = _review_date(as_of)
        scan = parse_scan_result(
            read_bounded_regular_file(
                scan_file, max_bytes=MAX_SCAN_RESULT_BYTES, description="scan report"
            )
        )
        result = reconcile_matches(
            tuple((match.id, match.purl) for match in scan.matches),
            triage_path=triage,
            coverage=ScanCoverage.COMPLETE if scan.complete else ScanCoverage.INCOMPLETE,
            as_of=day,
        )
        typer.echo(
            result.to_json() if output_format is ReconciliationFormat.JSON else result.summary()
        )
    except (BoundedFileReadError, ScanResultParseError, ReconciliationError, OSError) as exc:
        typer.echo(f"Reconciliation failed: {str(exc)!a}", err=True)
        raise typer.Exit(1) from exc
    if not scan.complete:
        typer.echo("Scan coverage is incomplete; review cannot be cleared.", err=True)
        raise typer.Exit(1)
