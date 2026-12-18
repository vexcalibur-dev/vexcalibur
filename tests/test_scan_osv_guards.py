"""Offline regressions for OSV lookup and advisory trust boundaries."""

from pathlib import Path

import httpx
import pytest
from packageurl import PackageURL
from typer.testing import CliRunner

import vexcalibur.api as api
from vexcalibur.cli import app
from vexcalibur.sources import osv, osv_details

MIRROR = "https://mirror.example.test"
SBOM = Path(__file__).parent / "fixtures" / "sbom" / "spdx2-json-simple.json"


def _mirror(monkeypatch, handler):
    clients = []
    client_type = httpx.Client

    def create(**kwargs):
        client = client_type(transport=httpx.MockTransport(handler), **kwargs)
        clients.append(client)
        return client

    monkeypatch.setattr(httpx, "Client", create)
    return clients


@pytest.mark.parametrize(
    "body",
    [
        {"error": "bad package", "results": [{}, {}]},
        {"results": [{}, {"error": "bad package"}]},
        {"results": [{"error": {"message": "bad package"}, "vulns": []}, {}]},
        {"results": [{"vulns": [{"id": "ADV", "modified": "0001-01-01T00:00:00+01:00"}]}, {}]},
        {"results": [{"vulns": [{"id": "ADV", "modified": "9999-12-31T23:59:59-01:00"}]}, {}]},
    ],
)
def test_scan_rejects_failed_batch_without_output(monkeypatch, body):
    clients = _mirror(monkeypatch, lambda request: httpx.Response(200, json=body))
    result = CliRunner().invoke(app, ["scan", str(SBOM), "--osv-url", MIRROR, "--format", "json"])
    assert result.exit_code == 1
    assert not result.stdout and "Scan failed" in result.stderr
    assert "bad package" not in result.stderr
    assert clients[0].is_closed


def test_single_query_distinguishes_empty_result_from_error(monkeypatch):
    bodies = iter([{}, {"error": "bad package"}])
    _mirror(monkeypatch, lambda request: httpx.Response(200, json=next(bodies)))
    client = osv.OsvClient(base_url=MIRROR)
    package = PackageURL.from_string("pkg:npm/demo@1")
    assert client.query(package).vulnerabilities == ()
    with pytest.raises(osv.OsvResponseError, match="error"):
        client.query(package)


def test_one_client_for_pagination_and_advisories(monkeypatch):
    bodies = iter(
        [
            {"results": [{"vulns": [{"id": "A"}], "next_page_token": "next"}, {}]},
            {"results": [{"vulns": [{"id": "B"}]}]},
            {"id": "A"},
            {"id": "B"},
        ]
    )

    def handler(request):
        assert request.headers["X-Mirror"] == "fixture"
        return httpx.Response(200, json=next(bodies))

    clients = _mirror(monkeypatch, handler)
    result = api.scan_sbom(
        input_file=SBOM, osv_base_url=MIRROR, osv_headers={"X-Mirror": "fixture"}
    )
    assert [match.id for match in result.matches] == ["A", "B"]
    assert len(clients) == 1 and clients[0].is_closed


def test_scan_deadline_includes_batch_and_all_details(monkeypatch):
    now = 0.0
    bodies = iter(
        [{"results": [{"vulns": [{"id": "A"}, {"id": "B"}]}, {}]}, {"id": "A"}, {"id": "B"}]
    )

    def handler(request):
        nonlocal now
        now += osv.DEFAULT_OSV_OPERATION_TIMEOUT / 3
        return httpx.Response(200, json=next(bodies))

    monkeypatch.setattr(osv.time, "monotonic", lambda: now)
    clients = _mirror(monkeypatch, handler)
    with pytest.raises(api.OsvClientError, match="overall deadline"):
        api.scan_sbom(input_file=SBOM, osv_base_url=MIRROR)
    assert len(clients) == 1 and clients[0].is_closed


def test_injected_client_survives_detail_error():
    def handler(request):
        if request.method == "POST":
            return httpx.Response(200, json={"results": [{"vulns": [{"id": "ADV"}]}]})
        return httpx.Response(200, json={"id": "ADV", "error": "bad package"})

    component = api.ComponentIdentity(
        ref="demo", name="demo", version="1", purl=PackageURL.from_string("pkg:npm/demo@1")
    )
    with httpx.Client(transport=httpx.MockTransport(handler)) as http:
        source = osv.OsvSource(client=osv.OsvClient(base_url=MIRROR, client=http))
        with pytest.raises(osv.OsvResponseError, match="error"):
            list(source.scan_advisories((component,)))
        assert not http.is_closed


@pytest.mark.parametrize(
    "raw",
    [
        {"affected": [{}] * 10_000},
        {"affected": [{"ranges": [{}] * 3000}] * 2},
        {"affected": [{"ranges": [{"type": "SEMVER", "events": [{}] * 1000}] * 5}]},
        {"affected": [{"severity": [{}] * 200}] * 25},
        {"severity": [{}] * 257},
        {"affected": [{"severity": [{}] * 257}]},
    ],
    ids=["affected", "ranges", "events", "aggregate-severity", "severity", "package-severity"],
)
def test_oversized_advisory_rejected_before_model_construction(monkeypatch, raw):
    def unexpected(*args, **kwargs):
        pytest.fail("unbounded advisory passed to model validation")

    monkeypatch.setattr(osv_details._Advisory, "model_validate", unexpected)
    with pytest.raises(ValueError, match="limit"):
        osv_details.AdvisoryDetails(raw)


def test_advisory_budget_counts_each_record_once(monkeypatch):
    monkeypatch.setattr(osv_details, "_MAX_ADVISORY_RECORDS", 5)
    severity = [{"type": "CVSS_V3", "score": "vector"}]
    events = [{"fixed": "2"}]
    raw = {
        "severity": severity,
        "affected": [
            {
                "package": {"ecosystem": "npm", "name": "demo"},
                "severity": severity,
                "ranges": [{"type": "SEMVER", "events": events}],
            }
        ],
    }
    details = osv_details.AdvisoryDetails(raw)
    assert details.for_package(PackageURL.from_string("pkg:npm/demo@1"))[1] == ("2",)
    events.append({"fixed": "3"})
    with pytest.raises(ValueError, match="limit"):
        osv_details.AdvisoryDetails(raw)


@pytest.mark.parametrize(
    "raw",
    [
        {"affected": {}},
        {"affected": [None]},
        {"affected": [{"ranges": "bad"}]},
        {"affected": [{"ranges": [None]}]},
        {"affected": [{"ranges": [{"type": "SEMVER", "events": {}}]}]},
        {"affected": [{"ranges": [{"type": "SEMVER", "events": [None]}]}]},
        {"affected": [{"severity": None}]},
        {"severity": [None]},
    ],
)
def test_malformed_advisory_is_a_lookup_failure(monkeypatch, raw):
    bodies = iter([{"results": [{"vulns": [{"id": "ADV"}]}, {}]}, {"id": "ADV", **raw}])
    _mirror(monkeypatch, lambda request: httpx.Response(200, json=next(bodies)))
    with pytest.raises(api.OsvResponseError, match="invalid OSV advisory details"):
        api.scan_sbom(input_file=SBOM, osv_base_url=MIRROR)


def test_shared_advisory_scopes_evidence_without_purls():
    def affected(package, value):
        return {
            "package": package,
            "severity": [{"type": "CVSS_V3", "score": value}],
            "ranges": [{"type": "ECOSYSTEM", "events": [{"fixed": value}]}],
        }

    details = osv_details.AdvisoryDetails(
        {
            "database_specific": {"severity": "LOW"},
            "affected": [
                affected({"ecosystem": "PyPI", "name": "Demo_Pkg"}, "2"),
                affected({"ecosystem": "npm", "name": "demo-pkg"}, "3"),
                affected({"ecosystem": "npm", "name": "@scope/demo-pkg"}, "4"),
                affected({"ecosystem": "Maven", "name": "org.example:demo-pkg"}, "5"),
                affected({"name": "demo-pkg"}, "no ecosystem"),
                affected({"ecosystem": "Other", "name": "demo-pkg"}, "unsupported"),
                affected({"ecosystem": "npm", "name": "demo-pkg", "purl": "pkg:npm/other"}, "6"),
            ],
        }
    )
    for package, value in [
        ("pkg:pypi/demo-pkg@1", "2"),
        ("pkg:npm/demo-pkg@1", "3"),
        ("pkg:npm/%40scope/demo-pkg@1", "4"),
        ("pkg:maven/org.example/demo-pkg@1", "5"),
        ("pkg:npm/other@1", "6"),
    ]:
        assert details.for_package(PackageURL.from_string(package)) == (
            (f"CVSS_V3: {value}",),
            (value,),
        )
    for package in [
        "pkg:npm/%40other/demo-pkg@1",
        "pkg:generic/demo-pkg@1",
        "pkg:maven/org.other/demo-pkg@1",
        "pkg:npm/demo-pkg@1?repository_url=private",
        "pkg:npm/demo-pkg@1#subpath",
    ]:
        assert details.for_package(PackageURL.from_string(package)) == (("LOW",), None)


@pytest.mark.parametrize(
    ("package", "ecosystem", "name"),
    [
        ("pkg:golang/example.test/org/demo@1", "Go", "example.test/org/demo"),
        ("pkg:nuget/Demo@1", "NuGet", "demo"),
        ("pkg:gem/demo@1", "RubyGems", "demo"),
        ("pkg:cargo/demo@1", "crates.io", "demo"),
    ],
)
def test_explicit_package_evidence_precedes_named_fallback(package, ecosystem, name):
    details = osv_details.AdvisoryDetails(
        {
            "affected": [
                {
                    "package": {"purl": package},
                    "severity": [{"type": "CVSS_V3", "score": "exact"}],
                },
                {
                    "package": {"ecosystem": ecosystem, "name": name},
                    "severity": [{"type": "CVSS_V3", "score": "fallback"}],
                    "ranges": [{"type": "SEMVER", "events": [{"fixed": "2"}]}],
                },
            ]
        }
    )
    assert details.for_package(PackageURL.from_string(package)) == (("CVSS_V3: exact",), ("2",))
