from __future__ import annotations

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_renovate_scans_the_csaf_validator_package() -> None:
    configuration = json.loads((ROOT / "renovate.json").read_text(encoding="utf-8"))
    tool_versions = dict(
        line.split(maxsplit=1)
        for line in (ROOT / ".tool-versions").read_text(encoding="utf-8").splitlines()
    )

    assert configuration["ignorePaths"] == [
        "**/node_modules/**",
        "**/bower_components/**",
        "**/vendor/**",
    ]
    assert configuration["semanticCommits"] == "enabled"
    assert configuration["prHourlyLimit"] == 2
    assert configuration["minimumReleaseAge"] == "5 days"
    assert configuration["minimumReleaseAgeBehaviour"] == "timestamp-required"
    assert configuration["internalChecksFilter"] == "strict"
    assert configuration["enabledManagers"] == ["github-actions", "npm", "pep621"]
    assert configuration["constraints"] == {"uv": tool_versions["uv"]}
    assert configuration["vulnerabilityAlerts"] == {"enabled": False}
    assert configuration["lockFileMaintenance"] == {"enabled": True}
    assert configuration["packageRules"] == [
        {
            "description": (
                "Group GitHub Actions updates as CI changes, which don't release Vexcalibur."
            ),
            "matchManagers": ["github-actions"],
            "groupName": "GitHub Actions",
            "semanticCommitType": "ci",
        },
        {
            "description": (
                "Group Python updates as fixes that release Vexcalibur, because any of "
                "them can move uv.lock pins that the release constraints and SBOM publish."
            ),
            "matchManagers": ["pep621"],
            "groupName": "Python dependencies",
            "semanticCommitType": "fix",
        },
        {
            "description": (
                "Title CSAF validator test fixture updates as build changes, "
                "which don't release Vexcalibur."
            ),
            "matchManagers": ["npm"],
            "semanticCommitType": "build",
            "semanticCommitScope": "deps-dev",
        },
        {
            "description": ("Group and automerge CSAF validator minor and patch updates."),
            "matchManagers": [
                "npm",
            ],
            "groupName": "CSAF validator npm",
            "matchUpdateTypes": ["minor", "patch"],
            "minimumReleaseAge": "14 days",
            "automerge": True,
        },
    ]
