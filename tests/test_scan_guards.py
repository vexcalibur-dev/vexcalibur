"""Fail-closed scan boundaries. All inventory and findings stay local."""

import json
import traceback

import pytest
from typer.testing import CliRunner

import vexcalibur.api as api
from vexcalibur.cli import app
from vexcalibur.sources.osv import ensure_osv_url_allowed

CANARY = "private-scan-canary"
PACKAGE = {"type": "library", "name": "demo", "purl": "pkg:generic/demo@1", "bom-ref": "demo"}
runner = CliRunner()


def _inputs(tmp_path, components, findings):
    sbom = tmp_path / "inventory.json"
    source = tmp_path / "findings.json"
    sbom.write_text(
        json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.6", "components": components}),
        encoding="utf-8",
    )
    source.write_text(json.dumps({"findings": findings}), encoding="utf-8")
    return sbom, source


def _assert_rejected(sbom, source, error, exit_code=2):
    with pytest.raises(error) as caught:
        api.scan_sbom(input_file=sbom, findings_file=source)
    assert CANARY not in "".join(traceback.format_exception(caught.value))
    cli = runner.invoke(app, ["scan", str(sbom), "--offline", "--findings-file", str(source)])
    assert cli.exit_code == exit_code and not cli.stdout
    assert cli.stderr and CANARY not in cli.stderr and "Traceback" not in cli.stderr


def _unexpected(*args, **kwargs):
    pytest.fail("scan reached inventory, credentials or transport before validation")


@pytest.mark.parametrize("consent", ["false", "true", 1, 42, ["yes"], object(), False])
def test_public_consent_requires_literal_true_before_io(monkeypatch, tmp_path, consent):
    with pytest.raises(api.OsvConfigurationError):
        ensure_osv_url_allowed(osv_base_url="https://api.osv.dev", allow_public_osv=consent)
    monkeypatch.setattr("vexcalibur.scan.load_inventory", _unexpected)
    monkeypatch.setattr("vexcalibur.scan.resolve_github_token", _unexpected)
    monkeypatch.setattr("vexcalibur.scan.GithubSbomClient", _unexpected)
    monkeypatch.setattr("vexcalibur.sources.osv.OsvClient", _unexpected)
    with pytest.raises(api.OsvConfigurationError):
        api.scan_sbom(input_file=tmp_path / "missing", allow_public_osv=consent)
    with pytest.raises(api.OsvConfigurationError):
        api.scan_github_sbom(repository="org/repo", allow_public_osv=consent)


def test_literal_consent_permits_lookup_without_opening_a_client(monkeypatch, tmp_path):
    monkeypatch.setattr("vexcalibur.sources.osv.OsvClient", _unexpected)
    monkeypatch.setattr("vexcalibur.scan.scan_osv", lambda source, components: iter(()))
    sbom, _ = _inputs(tmp_path, [PACKAGE], [])
    assert api.scan_sbom(input_file=sbom, allow_public_osv=True).scanned_count == 1


@pytest.mark.parametrize(
    "component",
    [
        None,
        {**PACKAGE, "components": [None]},
        {**PACKAGE, "purl": f"https://user:{CANARY}@example.test"},
    ],
)
def test_invalid_cyclonedx_components_are_private_input_errors(tmp_path, component):
    sbom, source = _inputs(tmp_path, [component], [])
    _assert_rejected(sbom, source, api.SbomError)


@pytest.mark.parametrize(
    "selector",
    [
        {"component_ref": CANARY},
        {"purl": f"pkg:generic/{CANARY}@2"},
        {"purl": f"https://user:{CANARY}@example.test"},
        {"component_ref": "demo", "source_url": f"https://user:{CANARY}@example.test"},
    ],
)
def test_rejected_local_inputs_are_private(tmp_path, selector):
    sbom, source = _inputs(tmp_path, [PACKAGE], [{"id": "ADV", **selector}])
    _assert_rejected(sbom, source, api.LocalFindingsError)


@pytest.mark.parametrize("modified", ["0001-01-01T00:00:00+01:00", "9999-12-31T23:59:59-01:00"])
def test_local_modified_must_fit_in_utc(tmp_path, modified):
    finding = {"id": CANARY, "component_ref": "demo", "modified": modified}
    sbom, source = _inputs(tmp_path, [PACKAGE], [finding])
    _assert_rejected(sbom, source, api.LocalFindingsError)


def test_rejected_advisory_id_is_private(tmp_path):
    finding = {"id": CANARY + " ", "component_ref": "demo"}
    sbom, source = _inputs(tmp_path, [PACKAGE], [finding])
    _assert_rejected(sbom, source, api.ScanOutputError, exit_code=1)


def test_result_parse_traceback_omits_rejected_credentials(tmp_path):
    sbom, source = _inputs(tmp_path, [PACKAGE], [{"id": "ADV", "component_ref": "demo"}])
    data = json.loads(api.scan_sbom(input_file=sbom, findings_file=source).to_json())
    data["matches"][0]["source_url"] = f"https://user:{CANARY}@example.test"
    with pytest.raises(api.ScanResultParseError) as caught:
        api.parse_scan_result(json.dumps(data))
    assert CANARY not in "".join(traceback.format_exception(caught.value))


@pytest.mark.parametrize("purl", [None, "pkg:npm/other", "pkg:npm/other@1"])
def test_duplicate_inventory_ref_fails_before_lookup(monkeypatch, tmp_path, purl):
    monkeypatch.setattr("vexcalibur.scan.scan_osv", _unexpected)
    ref = {"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl"}
    installed = {
        "SPDXID": "installed",
        "externalRefs": [{**ref, "referenceLocator": "pkg:npm/demo@1"}],
    }
    duplicate = {"SPDXID": "same"}
    if purl is not None:
        duplicate["externalRefs"] = [{**ref, "referenceLocator": purl}]
    data = {"spdxVersion": "SPDX-2.3", "packages": [installed, {"SPDXID": " same "}, duplicate]}
    sbom = tmp_path / "spdx.json"
    sbom.write_text(json.dumps(data), encoding="utf-8")
    with pytest.raises(api.SbomError, match="duplicate"):
        api.scan_sbom(input_file=sbom, osv_base_url="https://mirror.example.test")


def test_identical_missing_components_cannot_collapse_during_extraction(tmp_path):
    missing = {"type": "library", "name": "missing", "bom-ref": CANARY}
    sbom, source = _inputs(tmp_path, [PACKAGE, missing, missing], [])
    _assert_rejected(sbom, source, api.SbomError)
