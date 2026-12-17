import json
from pathlib import Path

import pytest
from packageurl import PackageURL

from vexcalibur.api import (
    ComponentIdentity,
    LocalFindingsError,
    OpenVexJsonRenderer,
    generate_vex_from_local_findings_result,
)
from vexcalibur.sources import local

PACKAGE = "pkg:deb/debian/libsqlite3-0"
FIRST = f"{PACKAGE}@3.45?arch=amd64&distro=debian"
SECOND = f"{PACKAGE}@3.46?arch=arm64"


def _component(ref: str, purl: str) -> ComponentIdentity:
    parsed = PackageURL.from_string(purl)
    return ComponentIdentity(ref=ref, name=parsed.name, version=parsed.version, purl=parsed)


def _write(tmp_path: Path, *findings: dict[str, str]) -> Path:
    path = tmp_path / "findings.json"
    path.write_text(json.dumps({"findings": findings}), encoding="utf-8")
    return path


def test_offline_generation_keeps_each_matched_product(tmp_path: Path) -> None:
    sbom = tmp_path / "sbom.json"
    sbom.write_text(
        json.dumps(
            {
                "bomFormat": "CycloneDX",
                "specVersion": "1.6",
                "version": 1,
                "components": [
                    {"type": "library", "bom-ref": ref, "name": "libsqlite3-0", "purl": purl}
                    for ref, purl in (("first", FIRST), ("second", SECOND))
                ],
            }
        ),
        encoding="utf-8",
    )
    result = generate_vex_from_local_findings_result(
        input_file=sbom,
        findings_file=_write(
            tmp_path,
            {
                "id": "CVE-2026-0001",
                "purl": PACKAGE,
                "analysis_state": "not_affected",
                "impact_statement": "The application never imports SQLite.",
            },
        ),
        renderer=OpenVexJsonRenderer(author="https://example.test"),
    )
    assert [(finding.component_ref, finding.purl) for finding in result.findings] == [
        ("first", FIRST),
        ("second", SECOND),
    ]
    statements = json.loads(result.rendered_document)["statements"]
    assert [
        (statement["status"], product["@id"], product["identifiers"]["purl"])
        for statement in statements
        for product in statement["products"]
    ] == [("not_affected", FIRST, FIRST), ("not_affected", SECOND, SECOND)]


@pytest.mark.parametrize(
    ("selector", "refs"),
    [
        (PACKAGE, ["first", "second", "plain"]),
        (f"{PACKAGE}?arch=amd64", ["first"]),
        (f"{PACKAGE}?distro=debian&arch=amd64", ["first"]),
        (f"{PACKAGE}#lib", ["lib"]),
        ("pkg:pypi/Some_Package", ["normalized"]),
        ("pkg:npm/@team/example", ["scoped"]),
    ],
)
def test_selector_scope(tmp_path: Path, selector: str, refs: list[str]) -> None:
    components = (
        _component("first", FIRST),
        _component("second", SECOND),
        _component("plain", PACKAGE),
        _component("lib", f"{FIRST}#lib"),
        _component("other-type", "pkg:generic/debian/libsqlite3-0@3.45"),
        _component("other-namespace", "pkg:deb/ubuntu/libsqlite3-0@3.45"),
        _component("other-name", "pkg:deb/debian/libsqlite3-dev@3.45"),
        _component("normalized", "pkg:pypi/some-package@1"),
        _component("scoped", "pkg:npm/%40team/example@1"),
    )
    matches = local.load_local_findings(
        _write(tmp_path, {"id": "A", "purl": selector}), components=components
    )
    assert [finding.component_ref for finding in matches] == refs


@pytest.mark.parametrize("exact", [{"component_ref": "first"}, {"purl": FIRST}])
@pytest.mark.parametrize("reverse", [False, True])
def test_exception_is_local_to_component_and_id(
    tmp_path: Path, exact: dict[str, str], reverse: bool
) -> None:
    records = [
        {"id": "A", "purl": PACKAGE, "analysis_detail": "broad"},
        {"id": "B", "purl": PACKAGE, "analysis_detail": "another"},
        {"id": "A", **exact, "analysis_detail": "reviewed", "source_name": "Team"},
    ]
    if reverse:
        records.reverse()
    matches = local.load_local_findings(
        _write(tmp_path, *records),
        components=(_component("first", FIRST), _component("second", SECOND)),
    )
    assert sorted((f.id, f.purl, f.analysis_detail) for f in matches) == [
        ("A", FIRST, "reviewed"),
        ("A", SECOND, "broad"),
        ("B", FIRST, "another"),
        ("B", SECOND, "another"),
    ]


def test_exact_duplicates_remain_for_renderer(tmp_path: Path) -> None:
    matches = local.load_local_findings(
        _write(
            tmp_path,
            {"id": "A", "purl": FIRST},
            {"id": "A", "component_ref": "first"},
            {"id": "A", "purl": PACKAGE},
        ),
        components=(_component("first", FIRST),),
    )
    assert len(matches) == 2
    assert matches[0] == matches[1]


@pytest.mark.parametrize(
    ("selector", "error"),
    [
        ({"purl": f"{PACKAGE}?arch=arm64"}, "unknown purl"),
        ({"purl": f"{PACKAGE}@3.45?arch=amd64"}, "unknown purl"),
        ({"component_ref": "first", "purl": PACKAGE}, "does not match"),
        ({"purl": f"{PACKAGE}@"}, "empty version"),
        ({"purl": f"{PACKAGE}@%20"}, "empty version"),
        ({"purl": f"{PACKAGE}@\ud800"}, "not a valid package URL"),
        ({"purl": f"{PACKAGE}?arch="}, "empty or duplicate"),
        ({"purl": f"{PACKAGE}?arch=arm64&ARCH=amd64"}, "empty or duplicate"),
        ({"purl": f"{PACKAGE}#"}, "empty subpath"),
    ],
)
def test_selector_must_not_widen(tmp_path: Path, selector: dict[str, str], error: str) -> None:
    with pytest.raises(LocalFindingsError, match=error):
        local.load_local_findings(
            _write(tmp_path, {"id": "A", **selector}), components=(_component("first", FIRST),)
        )


@pytest.mark.parametrize("package", ["pkg:oci/demo", "pkg:huggingface/demo"])
def test_empty_version_cannot_override_a_selector(tmp_path: Path, package: str) -> None:
    components = (_component("plain", package), _component("versioned", f"{package}@abc"))
    selector = {"id": "A", "purl": package, "analysis_detail": "broad"}
    exact = {"id": "A", "purl": f"{package}@ABC", "analysis_detail": "exact"}
    matches = local.load_local_findings(_write(tmp_path, selector, exact), components=components)
    assert [(f.component_ref, f.analysis_detail) for f in matches] == [
        ("versioned", "exact"),
        ("plain", "broad"),
    ]
    with pytest.raises(LocalFindingsError, match="empty version"):
        local.load_local_findings(
            _write(tmp_path, selector, {**exact, "purl": f"{package}@%20"}), components=components
        )


def test_reject_ambiguous_product_even_with_other_matches(tmp_path: Path) -> None:
    with pytest.raises(LocalFindingsError, match="matches multiple components"):
        local.load_local_findings(
            _write(tmp_path, {"id": "A", "purl": PACKAGE}),
            components=(
                _component("first", FIRST),
                _component("second", SECOND),
                _component("alias", SECOND),
            ),
        )


def test_separate_version_must_not_merge_products(tmp_path: Path) -> None:
    separate = ComponentIdentity(
        ref="separate", name="django", purl=PackageURL.from_string("pkg:pypi/django"), version="1"
    )
    exact = _component("exact", "pkg:pypi/django@1")
    selector = {"id": "A", "purl": "pkg:pypi/django"}
    matches = local.load_local_findings(_write(tmp_path, selector), components=(separate,))
    assert matches[0].purl == "pkg:pypi/django"
    with pytest.raises(LocalFindingsError, match="multiple components for product"):
        local.load_local_findings(_write(tmp_path, selector), components=(exact, separate))
    matches = local.load_local_findings(
        _write(tmp_path, {"id": "A", "purl": "pkg:pypi/django@1"}), components=(exact, separate)
    )
    assert [finding.component_ref for finding in matches] == ["exact"]


def test_malformed_separate_version_only_matters_for_a_matching_selector(tmp_path: Path) -> None:
    separate = ComponentIdentity(
        ref="separate",
        name="libsqlite3-0",
        purl=PackageURL.from_string(f"{PACKAGE}?arch=arm64"),
        version="\ud800",
    )
    components = (_component("first", FIRST), separate)
    for purl in (FIRST, f"{PACKAGE}?arch=amd64"):
        matches = local.load_local_findings(
            _write(tmp_path, {"id": "A", "purl": purl}), components=components
        )
        assert [finding.component_ref for finding in matches] == ["first"]

    with pytest.raises(LocalFindingsError, match=r"invalid version.*'separate'"):
        local.load_local_findings(
            _write(tmp_path, {"id": "A", "purl": f"{PACKAGE}?arch=arm64"}), components=components
        )


def test_ref_disambiguates_an_unversioned_purl_without_expanding(tmp_path: Path) -> None:
    matches = local.load_local_findings(
        _write(tmp_path, {"id": "A", "component_ref": "second", "purl": PACKAGE}),
        components=(_component("first", PACKAGE), _component("second", PACKAGE)),
    )
    assert [(f.component_ref, f.purl) for f in matches] == [("second", PACKAGE)]


def test_reject_duplicate_refs(tmp_path: Path) -> None:
    with pytest.raises(LocalFindingsError, match="Duplicate component_ref"):
        local.load_local_findings(
            _write(tmp_path, {"id": "A", "purl": PACKAGE}),
            components=(_component("same", FIRST), _component("same", SECOND)),
        )


def test_reject_overlapping_selectors(tmp_path: Path) -> None:
    with pytest.raises(LocalFindingsError, match="overlapping versionless purls"):
        local.load_local_findings(
            _write(
                tmp_path, {"id": "A", "purl": PACKAGE}, {"id": "A", "purl": f"{PACKAGE}?arch=amd64"}
            ),
            components=(_component("first", FIRST),),
        )


def test_comparison_limit_counts_qualifier_misses_across_selectors(tmp_path: Path) -> None:
    components = tuple(_component(str(i), f"{PACKAGE}@1?build={i}") for i in range(1000))
    selectors = [{"id": "A", "purl": f"{PACKAGE}?build={i}"} for i in range(101)]
    matches = local.load_local_findings(_write(tmp_path, *selectors[:100]), components=components)
    assert [finding.component_ref for finding in matches] == [str(i) for i in range(100)]
    with pytest.raises(LocalFindingsError, match="exceeds 100000 candidate comparisons"):
        local.load_local_findings(_write(tmp_path, *selectors), components=components)


def test_bound_matches_before_overrides(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(local, "MAX_LOCAL_FINDINGS", 2)
    components = (_component("first", FIRST), _component("second", SECOND))
    selector = {"id": "A", "purl": PACKAGE}
    assert len(local.load_local_findings(_write(tmp_path, selector), components=components)) == 2
    with pytest.raises(LocalFindingsError, match="exceeds 2 component matches"):
        local.load_local_findings(
            _write(tmp_path, selector, {"id": "A", "purl": FIRST}), components=components
        )
