from __future__ import annotations

import json
import re
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]


def _tool_versions() -> dict[str, str]:
    return dict(
        line.split(maxsplit=1)
        for line in (ROOT / ".tool-versions").read_text(encoding="utf-8").splitlines()
    )


def test_renovate_scans_the_csaf_validator_package() -> None:
    configuration = json.loads((ROOT / "renovate.json").read_text(encoding="utf-8"))
    tool_versions = _tool_versions()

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
    assert configuration["enabledManagers"] == [
        "asdf",
        "custom.regex",
        "github-actions",
        "npm",
        "pep621",
    ]
    assert configuration["constraints"] == {"uv": tool_versions["uv"]}
    assert configuration["customManagers"] == [
        {
            "customType": "regex",
            "description": (
                "Track the uv version Renovate runs to update uv.lock, "
                "so it moves with the uv pin in .tool-versions."
            ),
            "managerFilePatterns": ["/^renovate\\.json$/"],
            "matchStrings": [
                '"constraints":\\s*\\{\\s*"uv":\\s*"(?<currentValue>[^"]+)"',
            ],
            "depNameTemplate": "uv",
            "datasourceTemplate": "github-releases",
            "packageNameTemplate": "astral-sh/uv",
        }
    ]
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
        {
            "description": (
                "Title development toolchain updates as build changes, "
                "which don't release Vexcalibur."
            ),
            "matchManagers": ["asdf", "custom.regex"],
            "matchFileNames": [".tool-versions", "renovate.json"],
            "semanticCommitType": "build",
            "semanticCommitScope": "deps-dev",
        },
        {
            "description": (
                "Update every uv pin together: .tool-versions, Renovate's own uv "
                "constraint, and setup-uv steps in jobs without a checkout. uv.lock is "
                "then always written by the uv that CI runs."
            ),
            "matchDatasources": ["github-releases"],
            "matchPackageNames": ["astral-sh/uv"],
            "groupName": "uv",
            "semanticCommitType": "build",
            "semanticCommitScope": "deps-dev",
        },
        {
            "description": (
                "Update Node.js in .tool-versions and the CSAF validator's engines "
                "range together, without automerge."
            ),
            "matchManagers": ["asdf", "npm"],
            "matchDepNames": ["node"],
            "groupName": "Node.js",
            "automerge": False,
        },
    ]


def test_tool_versions_pins_exact_releases() -> None:
    tool_versions = _tool_versions()

    assert sorted(tool_versions) == ["actionlint", "nodejs", "shellcheck", "uv"]
    for tool, version in tool_versions.items():
        assert re.fullmatch(r"\d+\.\d+\.\d+", version), tool


def test_renovate_uv_constraint_pattern_finds_the_configured_version() -> None:
    text = (ROOT / "renovate.json").read_text(encoding="utf-8")
    configuration = json.loads(text)
    (manager,) = configuration["customManagers"]
    (pattern,) = manager["matchStrings"]

    matches = re.findall(re.sub(r"\(\?<(?=[A-Za-z_])", "(?P<", pattern), text)

    assert matches == [configuration["constraints"]["uv"]]


def test_workflows_use_the_node_and_uv_versions_in_tool_versions() -> None:
    uv_version = _tool_versions()["uv"]
    setup_node_steps = 0
    setup_uv_steps = 0
    workflow_paths = sorted((ROOT / ".github" / "workflows").glob("*.y*ml"))
    for workflow_path in workflow_paths:
        workflow = yaml.safe_load(workflow_path.read_text(encoding="utf-8"))
        for job_name, job in workflow["jobs"].items():
            repository_checked_out = False
            for step in job.get("steps", []):
                action = step.get("uses", "").split("@", maxsplit=1)[0]
                with_inputs = step.get("with", {})
                location = f"{workflow_path.name}:{job_name}:{step.get('name')}"
                if action == "actions/checkout":
                    if "repository" not in with_inputs and "path" not in with_inputs:
                        repository_checked_out = True
                elif action == "actions/setup-node":
                    setup_node_steps += 1
                    assert repository_checked_out, location
                    assert "node-version" not in with_inputs, location
                    assert with_inputs.get("node-version-file") == ".tool-versions", location
                elif action == "astral-sh/setup-uv":
                    setup_uv_steps += 1
                    if repository_checked_out:
                        assert "version" not in with_inputs, location
                        assert with_inputs.get("version-file") == ".tool-versions", location
                    else:
                        # A job without a checkout can't read .tool-versions, so it
                        # repeats the pin. Renovate's uv group updates both together.
                        assert "version-file" not in with_inputs, location
                        assert with_inputs.get("version") == uv_version, location

    assert setup_node_steps > 0
    assert setup_uv_steps > 0


def test_csaf_validator_engines_match_the_pinned_node_major() -> None:
    package = json.loads(
        (ROOT / "tests" / "integration" / "csaf-validator" / "package.json").read_text(
            encoding="utf-8"
        )
    )
    node_major = _tool_versions()["nodejs"].split(".", maxsplit=1)[0]

    assert package["engines"] == {"node": f"{node_major}.x"}
