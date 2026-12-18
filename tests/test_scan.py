"""Offline coverage of the scan API, interchange format, and command."""

import json
from functools import partial
from pathlib import Path

import httpx
import pytest
from typer.testing import CliRunner

import vexcalibur.api as api
from vexcalibur import scan_result
from vexcalibur.cli import app
from vexcalibur.github_sbom import GithubSbomClient
from vexcalibur.sources import osv

FIXTURES = Path(__file__).parent / "fixtures"
SBOM = FIXTURES / "sbom" / "spdx2-json-simple.json"
FINDINGS = FIXTURES / "findings" / "spdx2-input-findings.json"
MIRROR = "https://mirror.example.test"
OFFLINE = ["--offline", "--findings-file", str(FINDINGS)]
runner = CliRunner()


def _file(tmp_path, name, document):
    path = tmp_path / name
    path.write_text(json.dumps(document), encoding="utf-8")
    return path


def _inventory(tmp_path, *components):
    return _file(
        tmp_path,
        "inventory.json",
        {
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "version": 1,
            "components": [{"type": "library", "name": "demo", **c} for c in components],
        },
    )


def _unexpected(*args, **kwargs):
    pytest.fail("unexpected network or credential access")


def test_offline_scan_round_trip_and_duplicate_pairs(monkeypatch, tmp_path):
    monkeypatch.setattr(osv, "OsvClient", _unexpected)
    findings = [
        {"id": "ADV-1", "component_ref": "SPDXRef-minimist", "fixed_version": "1"},
        {
            "id": "ADV-1",
            "component_ref": "SPDXRef-django",
            "remediation_category": "none_available",
        },
        {"id": "ADV-2", "component_ref": "SPDXRef-django"},
    ]
    path = _file(tmp_path, "findings.json", {"findings": [*findings, findings[0]]})
    result = api.scan_sbom(input_file=SBOM, findings_file=path, offline=True)
    assert isinstance(result, api.ScanResult)
    assert result.complete and not result.skipped and result.scanned_count == 2
    assert [(m.purl, m.id, m.fixed_versions) for m in result.matches] == [
        ("pkg:npm/minimist@0.0.8", "ADV-1", ("1",)),
        ("pkg:pypi/django@1.2", "ADV-1", ()),
        ("pkg:pypi/django@1.2", "ADV-2", None),
    ]
    assert result.schema_version == api.SCAN_RESULT_SCHEMA_VERSION == 1
    assert api.parse_scan_result(result.to_json()) == result
    _file(tmp_path, path.name, {"findings": findings[::-1]})
    cli = runner.invoke(app, ["scan", str(SBOM), "--findings-file", str(path), "--format", "json"])
    assert cli.exit_code == 0
    assert cli.stdout == result.to_json() + "\n"
    assert api.parse_scan_result(cli.stdout_bytes) == result


@pytest.mark.parametrize(
    ("filename", "count"),
    [
        ("cyclonedx-json-simple.json", 2),
        ("cyclonedx-xml-simple.xml", 0),
        ("spdx3-json-simple.json", 1),
        ("spdx2-json-simple.json", 0),
    ],
)
def test_no_matches_and_missing_purls(tmp_path, filename, count):
    path = FIXTURES / "sbom" / filename
    local = _file(tmp_path, "empty.json", {"findings": []})
    args = ["scan", str(path), "--offline", "--findings-file", str(local)]
    table = runner.invoke(app, args)
    cli = runner.invoke(app, [*args, "--format", "json"])
    assert table.exit_code == cli.exit_code == (3 if count else 0)
    result = api.parse_scan_result(cli.stdout)
    assert result.complete == (count == 0)
    assert result.matches == ()
    assert len(result.skipped) == count
    assert all(s.reason == "missing_purl" for s in result.skipped)
    assert "No matches for scanned components" in table.stdout
    assert ("incomplete" in table.stdout) == bool(count)
    assert api.scan_sbom(input_file=path, findings_file=local).to_json() == result.to_json()


def test_unusable_inventory_is_not_an_empty_scan(monkeypatch, tmp_path):
    monkeypatch.setattr(osv, "OsvClient", _unexpected)
    path = _inventory(tmp_path, {"purl": "pkg:pypi/demo"}, {"name": "missing"})
    with pytest.raises(api.SbomError, match="no usable"):
        api.scan_sbom(input_file=path, osv_base_url=MIRROR)
    cli = runner.invoke(app, ["scan", str(path), "--osv-url", MIRROR, "--format", "json"])
    assert cli.exit_code == 2
    assert not cli.stdout
    assert "2 skipped" in cli.stderr


@pytest.mark.parametrize(
    "args",
    [
        [],
        [str(SBOM)],
        [str(SBOM), "--offline"],
        [str(SBOM), "--github-repo", "a/b"],
        ["--github-repo", "a/b", *OFFLINE],
        ["--github-repo", "a/b"],
        ["--github-repo", "a/b", "--osv-url", "https://API.OSV.DEV./"],
        [str(SBOM), *OFFLINE, "--allow-public-osv"],
        [str(SBOM), *OFFLINE, "--osv-url", MIRROR],
    ],
)
def test_selection_and_consent_before_io(monkeypatch, args):
    monkeypatch.setattr("vexcalibur.scan.resolve_github_token", _unexpected)
    monkeypatch.setattr("vexcalibur.scan.GithubSbomClient", _unexpected)
    monkeypatch.setattr(osv, "OsvClient", _unexpected)
    cli = runner.invoke(app, ["scan", *args])
    assert cli.exit_code == 2
    assert not cli.stdout and cli.stderr


def test_github_scan_filters_repository_but_counts_other_skips(monkeypatch):
    def report(self, repo):
        assert repo.full_name == "org/repo"
        data = json.loads(SBOM.read_bytes())
        data["packages"].extend(
            [
                {
                    "SPDXID": "SPDXRef-Repository",
                    "externalRefs": [
                        {
                            "referenceCategory": "PACKAGE-MANAGER",
                            "referenceType": "purl",
                            "referenceLocator": "pkg:github/org/repo",
                        }
                    ],
                },
                {"SPDXID": "other", "name": "missing"},
            ]
        )
        return {"sbom": data}

    monkeypatch.setattr(GithubSbomClient, "_get_sbom_report", report)
    monkeypatch.setattr("vexcalibur.scan.resolve_github_token", lambda **kwargs: None)
    monkeypatch.setattr(osv, "OsvClient", _unexpected)
    result = api.scan_github_sbom(repository="org/repo", findings_file=FINDINGS)
    assert result.scanned_count == 2 and not result.complete
    assert [s.component_ref for s in result.skipped] == ["other"]
    cli = runner.invoke(
        app,
        ["scan", "--github-repo", "org/repo", "--findings-file", str(FINDINGS), "--format", "json"],
    )
    assert cli.exit_code == 3
    assert api.parse_scan_result(cli.stdout) == result


@pytest.mark.parametrize("ref", ["SPDXRef-Repository", "SPDXRef-project"])
def test_github_excludes_described_repository_without_purl(monkeypatch, tmp_path, ref):
    data = json.loads(SBOM.read_bytes())
    data["packages"].append({"SPDXID": ref, "name": "org/repo"})
    data["relationships"] = [
        {
            "spdxElementId": "SPDXRef-DOCUMENT",
            "relationshipType": "DESCRIBES",
            "relatedSpdxElement": ref,
        }
    ]
    monkeypatch.setattr(GithubSbomClient, "_get_sbom_report", lambda self, repo: {"sbom": data})
    monkeypatch.setattr("vexcalibur.scan.resolve_github_token", lambda **kwargs: None)
    cli = runner.invoke(
        app,
        ["scan", "--github-repo", "org/repo", "--findings-file", str(FINDINGS), "--format", "json"],
    )
    assert cli.exit_code == 0
    result = api.parse_scan_result(cli.stdout)
    assert result.complete and not result.skipped and result.scanned_count == 2
    local = api.scan_sbom(input_file=_file(tmp_path, "local.json", data), findings_file=FINDINGS)
    assert [skip.component_ref for skip in local.skipped] == [ref]


def test_local_explicit_refs_resolve_before_skipping_missing_version(tmp_path):
    path = _inventory(
        tmp_path,
        {"bom-ref": "installed", "purl": "pkg:pypi/demo", "version": "1"},
        {"bom-ref": "skipped", "purl": "pkg:pypi/demo"},
    )
    findings = [
        {"id": "ADV-A", "component_ref": "skipped"},
        {"id": "ADV-B", "component_ref": "installed"},
    ]
    source = _file(tmp_path, "local.json", {"findings": findings})
    result = api.scan_sbom(input_file=path, findings_file=source)
    assert [(m.component_ref, m.id) for m in result.matches] == [("installed", "ADV-B")]
    assert [s.component_ref for s in result.skipped] == ["skipped"]


def test_versionless_selector_with_exact_override_keeps_incomplete_coverage(tmp_path):
    path = _inventory(
        tmp_path,
        {"bom-ref": "installed", "purl": "pkg:pypi/demo@1"},
        {"bom-ref": "skipped", "purl": "pkg:pypi/demo"},
    )
    # The broad review covers all versions. The exact review wins for the installed one.
    findings = [
        {"id": "ADV", "purl": "pkg:pypi/demo"},
        {"id": "ADV", "component_ref": "installed", "fixed_version": "2"},
    ]
    source = _file(tmp_path, "local.json", {"findings": findings})
    result = api.scan_sbom(input_file=path, findings_file=source)
    assert not result.complete and result.scanned_count == 1
    assert [(s.component_ref, s.reason) for s in result.skipped] == [("skipped", "missing_version")]
    assert [(m.component_ref, m.fixed_versions) for m in result.matches] == [("installed", ("2",))]


def test_mirror_shared_advisory_and_version_fallback(monkeypatch, tmp_path):
    path = _inventory(
        tmp_path,
        {"bom-ref": "a", "purl": "pkg:pypi/demo", "version": "1+local"},
        {"bom-ref": "b", "purl": "pkg:npm/other@2"},
        {"bom-ref": "c", "purl": "pkg:npm/other@2"},
        {"bom-ref": "d", "purl": "pkg:npm/missing"},
    )
    calls = []

    def handler(request):
        assert request.headers["X-Mirror"] == "fixture"
        calls.append(str(request.url))
        if request.method == "POST":
            assert json.loads(request.content)["queries"] == [
                {"package": {"purl": "pkg:npm/other@2"}},
                {"package": {"purl": "pkg:pypi/demo"}, "version": "1+local"},
            ]
            return httpx.Response(200, json={"results": [{"vulns": [{"id": "ADV"}]}] * 2})
        return httpx.Response(
            200,
            json={
                "id": "ADV",
                "aliases": ["Z", "A", "A"],
                "database_specific": {"severity": "HIGH"},
                "severity": [{"type": "CVSS_V3", "score": "vector"}],
                "affected": [
                    {"ranges": [{"type": "SEMVER", "events": [{"fixed": "unscoped"}]}]},
                    {
                        "package": {"purl": "pkg:pypi/demo"},
                        "ranges": [
                            {"type": "ECOSYSTEM", "events": [{"fixed": "3"}, {"fixed": "2"}]},
                            {"type": "GIT", "events": [{"fixed": "commit"}]},
                        ],
                    },
                    {
                        "package": {"purl": "pkg:npm/other"},
                        "severity": [{"type": "CVSS_V4", "score": "other"}],
                    },
                ],
            },
        )

    monkeypatch.setattr(
        httpx, "Client", partial(httpx.Client, transport=httpx.MockTransport(handler))
    )
    result = api.scan_sbom(
        input_file=path,
        osv_base_url=MIRROR,
        osv_headers={"X-Mirror": "fixture"},
        osv_source_name="Private",
        osv_source_url="https://info.example.test/",
    )
    assert calls == [MIRROR + "/v1/querybatch", MIRROR + "/v1/vulns/ADV"]
    assert not result.complete and result.scanned_count == 3
    assert result.skipped[0].reason == "missing_version"
    assert [m.component_ref for m in result.matches] == ["b", "c", "a"]
    assert all(m.source_name == "Private" and m.aliases == ("A", "Z") for m in result.matches)
    other, _, demo = result.matches
    assert other.fixed_versions is None and other.severity == ("CVSS_V4: other",)
    assert demo.purl == "pkg:pypi/demo@1%2Blocal"
    assert demo.version == "1+local" and demo.fixed_versions == ("2", "3")
    assert demo.severity == ("CVSS_V3: vector", "HIGH")
    assert api.parse_scan_result(result.to_json()) == result


@pytest.mark.parametrize("failure", ["batch", "lookup", "id", "malformed", "budget", "count"])
def test_failed_or_invalid_lookup_is_not_clean(monkeypatch, failure):
    def handler(request):
        if request.method == "POST":
            if failure == "batch":
                return httpx.Response(500)
            return httpx.Response(200, json={"results": [{"vulns": [{"id": "ADV"}]}, {}]})
        if failure == "lookup":
            return httpx.Response(404)
        if failure == "malformed":
            return httpx.Response(200, json={"id": "ADV", "aliases": [1]})
        return httpx.Response(200, json={"id": "different" if failure == "id" else "ADV"})

    if failure == "count":
        monkeypatch.setattr(osv, "MAX_OSV_SCAN_ADVISORIES", 0)
    if failure == "budget":
        monkeypatch.setattr(
            osv,
            "OsvClient",
            partial(osv.OsvClient, max_response_bytes=48, max_total_response_bytes=48),
        )
    monkeypatch.setattr(
        httpx, "Client", partial(httpx.Client, transport=httpx.MockTransport(handler))
    )
    cli = runner.invoke(app, ["scan", str(SBOM), "--osv-url", MIRROR, "--format", "json"])
    assert cli.exit_code == 1
    assert not cli.stdout and "Scan failed" in cli.stderr


def test_terminal_safe_output_and_diagnostics(tmp_path):
    unsafe = "[red]\x1b[2J\n\r\u202e\u009b"
    path = _file(
        tmp_path,
        "unsafe",
        {
            "findings": [
                {
                    "id": "ADV-1",
                    "component_ref": "SPDXRef-django",
                    "source_name": unsafe,
                }
            ]
        },
    )
    args = ["scan", str(SBOM), "--findings-file", str(path)]
    for fmt in ("json", "table"):
        cli = runner.invoke(app, [*args, "--format", fmt])
        assert cli.exit_code == 0
        assert all(c == "\n" or (" " <= c <= "~") for c in cli.stdout)
        assert r"[red]\u001b[2J\n\r\u202e\u009b" in cli.stdout
    cli = runner.invoke(app, ["scan", str(tmp_path / unsafe), *OFFLINE])
    assert cli.exit_code == 2 and not cli.stdout
    assert unsafe not in cli.stderr


@pytest.mark.parametrize(
    "change",
    [
        {"schema_version": True},
        {"schema_version": 2},
        {"complete": False},
        {"complete": 1},
        {"extra": 1},
        {"scanned_count": 0},
        {"scanned_count": "1"},
        {
            "skipped": [
                {"reason": "missing_purl", "component_ref": None, "name": None, "purl": None}
            ]
        },
        {"matches": [{}]},
        {"matches": None},
    ],
)
def test_parser_rejects_schema_and_coverage_errors(change):
    data = json.loads(api.scan_sbom(input_file=SBOM, findings_file=FINDINGS).to_json())
    with pytest.raises(api.ScanResultParseError):
        api.parse_scan_result(json.dumps({**data, **change}))


@pytest.mark.parametrize(
    "change",
    [
        {"id": " "},
        {"id": ""},
        {"id": " ADV"},
        {"id": "ADV "},
        {"id": "ADV\x00X"},
        {"id": "ADV-e\u0301"},
        {"id": "A" * 1025},
        {"purl": "pkg:generic/ns%00x/demo@1", "version": "1"},
        {"purl": "pkg:generic/de%00mo@1", "version": "1"},
        {"purl": "pkg:generic/demo@1%002", "version": "1\x002"},
        {"purl": "pkg:generic/demo@1#x%00y", "version": "1"},
        {"purl": "pkg:generic/demo@1?k=x%00y", "version": "1"},
        {"version": "9"},
        {"purl": "pkg:pypi/django"},
        {"source_url": "https://secret@example.test"},
        {"source_url": "file:///tmp/report"},
        {"aliases": ["A", "A"]},
        {"severity": "high"},
        {"fixed_versions": [None]},
        {"extra": True},
    ],
)
def test_parser_rejects_invalid_matches(change):
    data = json.loads(api.scan_sbom(input_file=SBOM, findings_file=FINDINGS).to_json())
    data["matches"][0].update(change)
    with pytest.raises(api.ScanResultParseError):
        api.parse_scan_result(json.dumps(data))


def test_parser_accepts_printable_nfc_id_at_limit():
    data = json.loads(api.scan_sbom(input_file=SBOM, findings_file=FINDINGS).to_json())
    advisory = "A" * 1023 + "\u00e9"
    data["matches"][0]["id"] = advisory
    assert api.parse_scan_result(json.dumps(data)).matches[0].id == advisory


def test_parser_rejects_duplicate_keys_and_matches():
    text = api.scan_sbom(input_file=SBOM, findings_file=FINDINGS).to_json()
    data = json.loads(text)
    data["matches"] *= 2
    for invalid in (b"\xff", text.replace("{", '{"complete":true,', 1), json.dumps(data)):
        with pytest.raises(api.ScanResultParseError):
            api.parse_scan_result(invalid)


def test_output_and_input_limit_includes_newline(monkeypatch):
    result = api.scan_sbom(input_file=SBOM, findings_file=FINDINGS)
    text = result.to_json() + "\n"
    monkeypatch.setattr(scan_result, "MAX_SCAN_RESULT_BYTES", len(text))
    assert api.parse_scan_result(text) == result
    with pytest.raises(api.ScanResultParseError):
        api.parse_scan_result(text + " ")
    monkeypatch.setattr(scan_result, "MAX_SCAN_RESULT_BYTES", len(text) - 1)
    with pytest.raises(api.ScanOutputError):
        api.scan_sbom(input_file=SBOM, findings_file=FINDINGS)
    cli = runner.invoke(app, ["scan", str(SBOM), *OFFLINE, "--format", "json"])
    assert not cli.stdout and cli.exit_code == 1


@pytest.mark.parametrize(
    "reason,purl,ref",
    [
        ("missing_purl", "pkg:pypi/demo", "new"),
        ("missing_version", "pkg:pypi/demo@1", "new"),
        ("missing_version", None, "new"),
        ("missing_version", "pkg:pypi/django", "SPDXRef-django"),
        ("missing_purl", None, "SPDXRef-django"),
        ("missing_version", "pkg:generic/de%00mo", "new"),
    ],
)
def test_parser_rejects_inconsistent_skips(reason, purl, ref):
    data = json.loads(api.scan_sbom(input_file=SBOM, findings_file=FINDINGS).to_json())
    data["complete"] = False
    data["skipped"] = [{"reason": reason, "purl": purl, "name": "demo", "component_ref": ref}]
    with pytest.raises(api.ScanResultParseError):
        api.parse_scan_result(json.dumps(data))


def test_parser_rejects_duplicate_skip_refs_but_allows_anonymous_skips():
    data = json.loads(api.scan_sbom(input_file=SBOM, findings_file=FINDINGS).to_json())
    data["complete"] = False
    data["skipped"] = [
        {"reason": "missing_version", "purl": purl, "name": "demo", "component_ref": "same"}
        for purl in ("pkg:pypi/demo", "pkg:npm/demo")
    ]
    with pytest.raises(api.ScanResultParseError):
        api.parse_scan_result(json.dumps(data))
    data["skipped"] = [
        {"reason": "missing_purl", "purl": None, "name": "demo", "component_ref": None}
    ] * 2
    assert len(api.parse_scan_result(json.dumps(data)).skipped) == 2


@pytest.mark.parametrize("ref", ["SPDXRef-django", "extra"])
def test_parser_rejects_conflicting_identities_and_counts(ref):
    data = json.loads(api.scan_sbom(input_file=SBOM, findings_file=FINDINGS).to_json())
    data["scanned_count"] = 1
    data["matches"].append(
        {**data["matches"][0], "component_ref": ref, "id": "OTHER", "purl": "pkg:pypi/other@1.2"}
    )
    with pytest.raises(api.ScanResultParseError):
        api.parse_scan_result(json.dumps(data))


def test_conflicting_fix_evidence_is_not_a_match(tmp_path):
    finding = {"component_ref": "SPDXRef-django", "id": "ADV"}
    fixed = {**finding, "fixed_version": "2"}
    unavailable = {**finding, "remediation_category": "none_available"}
    for findings in ([fixed, unavailable], [{**fixed, **unavailable}]):
        path = _file(tmp_path, "fixes", {"findings": findings})
        with pytest.raises(api.ScanOutputError):
            api.scan_sbom(input_file=SBOM, findings_file=path)


def test_table_and_expanded_match_limits(monkeypatch, tmp_path):
    path = _file(
        tmp_path,
        "fixes",
        {
            "findings": [
                {
                    "component_ref": "SPDXRef-django",
                    "id": f"ADV-{i}",
                    "remediation_category": "none_available",
                }
                for i in range(5)
            ]
        },
    )
    result = api.scan_sbom(input_file=SBOM, findings_file=path)
    table = scan_result.scan_table(result)
    assert "none" in table and "unknown" in table
    monkeypatch.setattr(scan_result, "MAX_SCAN_RESULT_BYTES", len(table))
    with pytest.raises(api.ScanOutputError):
        scan_result.scan_table(result)
    with pytest.raises(api.ScanOutputError, match="matches exceed"):
        api.scan_sbom(input_file=SBOM, findings_file=path)


def test_no_match_mirror_response(monkeypatch):
    def handler(request):
        assert request.method == "POST"
        return httpx.Response(200, json={"results": [{}, {}]})

    monkeypatch.setattr(
        httpx, "Client", partial(httpx.Client, transport=httpx.MockTransport(handler))
    )
    cli = runner.invoke(app, ["scan", str(SBOM), "--osv-url", MIRROR, "--format", "json"])
    assert cli.exit_code == 0
    result = api.parse_scan_result(cli.stdout)
    assert result.complete and result.scanned_count == 2 and not result.matches
