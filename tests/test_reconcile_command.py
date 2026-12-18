"""Offline reconciliation CLI and runnable documentation."""

import json
import runpy
from pathlib import Path

import pytest
from typer.testing import CliRunner

from vexcalibur.cli import app

EXAMPLES = Path(__file__).resolve().parents[1] / "docs" / "examples"
TRIAGE = EXAMPLES / "triage.json"


@pytest.fixture
def report(tmp_path: Path) -> Path:
    path = tmp_path / "scan.json"
    path.write_text(
        json.dumps(
            {
                "schema_version": 1,
                "complete": True,
                "scanned_count": 1,
                "skipped": [],
                "matches": [],
            }
        ),
        encoding="utf-8",
    )
    return path


def test_complete_and_partial(report: Path) -> None:
    args = ["reconcile", str(report), "--triage", str(TRIAGE)]
    runner = CliRunner()
    result = runner.invoke(app, args)
    assert result.exit_code == 0, result.output
    assert "Need review: 0" in result.stdout
    scan = json.loads(report.read_text(encoding="utf-8"))
    scan["complete"] = False
    scan["skipped"] = [
        dict.fromkeys(("component_ref", "name", "purl")) | {"reason": "missing_purl"}
    ]
    report.write_text(json.dumps(scan), encoding="utf-8")
    result = runner.invoke(app, [*args, "--format", "json"])
    assert result.exit_code == 1
    assert json.loads(result.stdout)["needs_review"] is True
    assert "incomplete" in result.stderr


@pytest.mark.parametrize("partial", [True, False])
def test_expired_or_partial_match(report: Path, partial: bool) -> None:
    scan = json.loads(report.read_text(encoding="utf-8"))
    if partial:
        scan["complete"] = False
        scan["skipped"] = [
            {"reason": "missing_purl", "component_ref": None, "name": None, "purl": None}
        ]
    scan["matches"] = [
        {
            "id": "EXAMPLE-2",
            "purl": "pkg:pypi/example@1.1",
            "version": "1.1",
            "component_ref": "example",
            "name": "example",
            "source_name": "local",
            "source_url": "https://example.org",
            "aliases": None,
            "severity": None,
            "fixed_versions": None,
        }
    ]
    report.write_text(json.dumps(scan), encoding="utf-8")
    result = CliRunner().invoke(
        app,
        [
            "reconcile",
            str(report),
            "--triage",
            str(TRIAGE),
            "--as-of",
            "2026-01-15" if partial else "2026-02-15",
            "--format",
            "json",
        ],
    )
    assert result.exit_code == int(partial), result.output
    payload = json.loads(result.stdout)
    if partial:
        assert payload["review_count"] == 0
        assert payload["reviewed_by_state"] == {"exploitable": 1}
    else:
        assert payload["matches"][0]["outcome"] == "expired"
    assert payload["needs_review"] is True


@pytest.mark.parametrize("extra", [[], ["--as-of", "20260101"], ["--as-of", "2026-02-30"]])
def test_invalid_input(report: Path, extra: list[str]) -> None:
    if not extra:
        report.write_text("{}", encoding="utf-8")
    result = CliRunner().invoke(app, ["reconcile", str(report), "--triage", str(TRIAGE), *extra])
    assert result.exit_code == 1
    assert not result.stdout
    assert "Reconciliation failed" in result.stderr


def test_two_releases(capsys: pytest.CaptureFixture[str]) -> None:
    runpy.run_path(str(EXAMPLES / "reconcile_releases.py"), run_name="__main__")
    first, second = capsys.readouterr().out.split("Release 1.1")
    assert "Need review: 0" in first
    assert "exploitable: 1" in first
    assert "expired: 1" in second
    assert "new: 1" in second
    assert "Decisions without an observed match: 1" in second
