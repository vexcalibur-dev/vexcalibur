"""Compare two releases against the same reviewed decisions, without network access."""

from datetime import date
from pathlib import Path

from vexcalibur import api

TRIAGE = Path(__file__).with_name("triage.json")


def main() -> None:
    """Print the work remaining after each release's scan."""
    for version, day in (("1.0", "2026-01-15"), ("1.1", "2026-02-15")):
        package = f"pkg:pypi/example@{version}"
        matches = (
            ("EXAMPLE-1", package),
            ("EXAMPLE-2", package),
            ("EXAMPLE-3" if version == "1.0" else "EXAMPLE-4", package),
        )
        result = api.reconcile_matches(
            matches,
            triage_path=TRIAGE,
            coverage=api.ScanCoverage.COMPLETE,
            as_of=date.fromisoformat(day),
        )
        print(f"Release {version}")
        print(result.summary())


if __name__ == "__main__":
    main()
