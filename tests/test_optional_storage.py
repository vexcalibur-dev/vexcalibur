"""Local findings must remain usable without a database or optional libraries."""

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

FIXTURES = Path(__file__).resolve().parent / "fixtures"

# Start outside pytest: its plugins may have already imported sqlite3.
RUN_CLI = """
import sys
sys.modules["univers"] = None
if sys.argv.pop(1) == "blocked":
    sys.modules["sqlite3"] = sys.modules["_sqlite3"] = None

from vexcalibur import api
from vexcalibur.cli import app

app(prog_name="vexcalibur")
"""


@pytest.mark.parametrize("sqlite", ["available", "blocked"])
def test_local_generation_without_storage(tmp_path: Path, sqlite: str) -> None:
    if sqlite == "available":
        pytest.importorskip("sqlite3")
    environment = {key: os.environ[key] for key in ("SYSTEMROOT", "WINDIR") if key in os.environ}
    for key in ("HOME", "USERPROFILE", "LOCALAPPDATA", "APPDATA", "XDG_CACHE_HOME"):
        environment[key] = str(tmp_path)
    result = subprocess.run(  # noqa: S603 - fixed interpreter, script and repository fixtures
        [
            sys.executable,
            "-I",
            "-B",
            "-c",
            RUN_CLI,
            sqlite,
            "generate",
            str(FIXTURES / "sbom/spdx2-json-simple.json"),
            "--offline",
            "--findings-file",
            str(FIXTURES / "findings/spdx2-input-findings.json"),
            "--timestamp",
            "2026-06-23T00:00:00Z",
        ],
        cwd=tmp_path,
        env=environment,
        capture_output=True,
        check=True,
        timeout=30,
    )

    assert json.loads(result.stdout)["vulnerabilities"][0]["id"] == "CVE-2026-0001"
    assert not list(tmp_path.iterdir())
