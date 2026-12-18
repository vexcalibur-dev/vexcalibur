import json
from dataclasses import replace
from datetime import datetime
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator, FormatChecker
from packageurl import PackageURL

from vexcalibur import api
from vexcalibur.document import VexDocument, vex_document_from_findings
from vexcalibur.domain import (
    ComponentIdentity,
    VexAnalysisState,
    VexJustification,
    VexRemediationCategory,
    VulnerabilityFinding,
)
from vexcalibur.generate import generate_vex_from_local_findings
from vexcalibur.openvex import (
    OPENVEX_CONTEXT,
    OpenVexJsonRenderer,
    OpenVexRenderError,
    render_openvex_json,
)
from vexcalibur.openvex_revision import PreviousOpenVex
from vexcalibur.sbom import load_cyclonedx_json
from vexcalibur.sources.osv import (
    OsvQueryResult,
    OsvVulnerabilitySummary,
    findings_from_osv_results,
)
from vexcalibur.vex import parse_timestamp

FIXTURE_ROOT = Path(__file__).parent / "fixtures"
SCHEMA_PATH = FIXTURE_ROOT / "schemas" / "openvex-0.2.0.schema.json"
GOLDEN_ROOT = Path(__file__).parent / "golden"
OPENVEX_SCHEMA = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
VALIDATOR = Draft202012Validator(OPENVEX_SCHEMA, format_checker=FormatChecker())
TIMESTAMP = parse_timestamp("2026-06-23T00:00:00Z")


def _components() -> tuple[ComponentIdentity, ...]:
    return load_cyclonedx_json(FIXTURE_ROOT / "sbom" / "cyclonedx-json-simple.json")


def _finding(
    *,
    component: ComponentIdentity | None = None,
    vulnerability_id: str = "CVE-2026-0001",
    state: VexAnalysisState = VexAnalysisState.IN_TRIAGE,
    detail: str = "Review is underway.",
    action_statement: str | None = None,
    impact_statement: str | None = None,
    fixed_version: str | None = None,
    modified: datetime | None = None,
    source_name: str = "Internal Review",
    source_url: str = "https://security.example.test/vulnerabilities/CVE-2026-0001",
) -> VulnerabilityFinding:
    selected_component = _components()[0] if component is None else component
    return VulnerabilityFinding(
        id=vulnerability_id,
        source_name=source_name,
        source_url=source_url,
        component_ref=selected_component.ref,
        purl=selected_component.purl.to_string(),
        modified=modified,
        analysis_state=state,
        analysis_detail=detail,
        action_statement=action_statement,
        impact_statement=impact_statement,
        fixed_version=fixed_version,
    )


def _validate(document_json: str) -> dict[str, object]:
    document = json.loads(document_json)
    VALIDATOR.validate(document)
    assert document["@context"] == OPENVEX_CONTEXT
    assert document["statements"]
    for statement in document["statements"]:
        assert statement["products"]
    return document


@pytest.mark.parametrize("impact", [None, "Feature disabled."])
def test_local_justifications(tmp_path: Path, impact: str | None) -> None:
    path = tmp_path / "findings.json"
    findings = [
        {
            "id": f"CVE-2026-{index:04d}",
            "component_ref": "component:django",
            "analysis_state": "not_affected",
            "impact_statement": impact,
            "justification": reason.value,
        }
        for index, reason in enumerate(VexJustification, start=1)
    ]
    path.write_text(json.dumps({"findings": findings}), encoding="utf-8")
    generated = generate_vex_from_local_findings(
        input_file=FIXTURE_ROOT / "sbom" / "cyclonedx-json-simple.json",
        findings_file=path,
        timestamp=TIMESTAMP,
        renderer=OpenVexJsonRenderer(author="Test"),
    )
    statements = _validate(generated)["statements"]
    assert {s["justification"] for s in statements} == {r.value for r in VexJustification}
    assert all(s.get("impact_statement") == impact for s in statements)


def test_render_openvex_matches_all_states_golden_and_official_schema() -> None:
    generated = generate_vex_from_local_findings(
        input_file=FIXTURE_ROOT / "sbom" / "cyclonedx-json-simple.json",
        findings_file=FIXTURE_ROOT / "findings" / "all-analysis-states.json",
        timestamp=TIMESTAMP,
        renderer=OpenVexJsonRenderer(
            author="Vexcalibur Test Maintainers",
            role="Document producer",
        ),
    )

    assert generated == (GOLDEN_ROOT / "openvex-vex-all-analysis-states.json").read_text(
        encoding="utf-8"
    )
    document = _validate(generated)
    statements = document["statements"]
    assert [statement["status"] for statement in statements] == [
        "fixed",
        "affected",
        "under_investigation",
        "not_affected",
        "not_affected",
    ]
    assert statements[1]["action_statement"] == "Upgrade minimist to version 1.2.8 or later."
    assert "impact_statement" not in statements[1]
    assert statements[3]["impact_statement"].startswith("The source matched")
    assert statements[4]["impact_statement"].startswith("The deployment does not enable")
    assert "Confirmed fixed product version: 1.2" in statements[0]["status_notes"]
    assert all("last_updated" not in statement for statement in statements)
    assert "last_updated" not in document


@pytest.mark.parametrize(
    "source_url",
    (
        "https://audit-user@example.test/advisory",
        "https://audit-user:super-secret@example.test/advisory",  # pragma: allowlist secret
        "https://audit%2Duser:super%2Dsecret@example.test/advisory",  # pragma: allowlist secret
    ),
)
def test_openvex_renderer_rejects_source_url_userinfo_without_echoing_it(
    source_url: str,
) -> None:
    finding = _finding(source_url=source_url)

    with pytest.raises(OpenVexRenderError, match="must not include userinfo") as captured:
        render_openvex_json(
            components=_components(),
            findings=(finding,),
            author="Vexcalibur Test Maintainers",
        )

    assert "audit" not in str(captured.value)


def test_openvex_document_renderer_rejects_conflicting_product_version() -> None:
    finding = _finding()
    document = vex_document_from_findings(components=_components(), findings=(finding,))
    product = replace(document.products[0], version="9.9")
    document = replace(
        document,
        products=(product,),
        assertions=(replace(document.assertions[0], product=product),),
    )

    with pytest.raises(OpenVexRenderError, match="conflicting version identity"):
        OpenVexJsonRenderer(author="Vexcalibur Test Maintainers")._render_document(
            document=document
        )


def test_openvex_compatibility_renderer_adapts_then_delegates() -> None:
    components = _components()
    finding = _finding(component=components[0])
    received: dict[str, object] = {}

    class RecordingRenderer(OpenVexJsonRenderer):
        def _render_document(
            self,
            *,
            document: VexDocument,
            timestamp: datetime | None = None,
        ) -> str:
            received.update(document=document, timestamp=timestamp)
            return "rendered-document"

    rendered = RecordingRenderer(author="Example Security Team").render(
        components=components,
        findings=(finding,),
        timestamp=TIMESTAMP,
    )

    assert rendered == "rendered-document"
    assert received["timestamp"] == TIMESTAMP
    document = received["document"]
    assert isinstance(document, VexDocument)
    assert document.assertions[0].product.key == components[0].ref


def test_openvex_groups_products_and_is_input_order_independent() -> None:
    components = _components()
    first = _finding(component=components[0])
    second = replace(
        first,
        component_ref=components[1].ref,
        purl=components[1].purl.to_string(),
    )

    forward = render_openvex_json(
        components=components,
        findings=(first, second, first),
        author="Example Security Team",
        timestamp=TIMESTAMP,
    )
    reverse = render_openvex_json(
        components=tuple(reversed(components)),
        findings=(second, first),
        author="Example Security Team",
        timestamp=TIMESTAMP,
    )

    assert forward == reverse
    document = _validate(forward)
    assert document["statements"] == [
        {
            "products": [
                {
                    "@id": "pkg:npm/minimist@0.0.8",
                    "identifiers": {"purl": "pkg:npm/minimist@0.0.8"},
                },
                {
                    "@id": "pkg:pypi/django@1.2",
                    "identifiers": {"purl": "pkg:pypi/django@1.2"},
                },
            ],
            "status": "under_investigation",
            "status_notes": (
                "Analysis detail: Review is underway.\n"
                "Source: Internal Review "
                "(https://security.example.test/vulnerabilities/CVE-2026-0001)\n"
                "Original Vexcalibur analysis state: in_triage"
            ),
            "vulnerability": {"name": "CVE-2026-0001", "@id": first.source_url},
        }
    ]


def test_openvex_ignores_remediation_category() -> None:
    finding = _finding()

    without_category = render_openvex_json(
        components=_components(),
        findings=(finding,),
        author="Example Security Team",
        timestamp=TIMESTAMP,
    )
    with_category = render_openvex_json(
        components=_components(),
        findings=(
            finding,
            replace(finding, remediation_category=VexRemediationCategory.WORKAROUND),
        ),
        author="Example Security Team",
        timestamp=TIMESTAMP,
    )

    assert with_category == without_category


@pytest.mark.parametrize(
    "conflict_kind",
    (
        "source",
        "detail",
        "modified",
        "description",
        "state",
    ),
)
def test_openvex_rejects_overlapping_assertions_for_one_product(
    conflict_kind: str,
) -> None:
    base = _finding(modified=TIMESTAMP)
    if conflict_kind == "source":
        second = replace(base, source_name="Second Source")
    elif conflict_kind == "detail":
        second = replace(base, analysis_detail="A different analysis.")
    elif conflict_kind == "modified":
        second = replace(base, modified=parse_timestamp("2026-06-24T00:00:00Z"))
    elif conflict_kind == "description":
        second = replace(base, description="Different descriptions cannot be merged.")
    else:
        second = replace(
            base,
            analysis_state=VexAnalysisState.RESOLVED,
            fixed_version="0.0.8",
        )

    with pytest.raises(OpenVexRenderError, match="overlapping assertions"):
        render_openvex_json(
            components=_components(),
            findings=(base, second),
            author="Example Security Team",
            timestamp=TIMESTAMP,
        )


def test_openvex_normalizes_naive_timestamps_and_content_derives_document_id() -> None:
    finding = _finding(modified=datetime(2026, 1, 2, 3, 4, 5))

    first = _validate(
        render_openvex_json(
            components=_components(),
            findings=(finding,),
            author="  Example Security Team  ",
            role="  Product security  ",
            timestamp=datetime(2026, 6, 23),
        )
    )
    repeated = _validate(
        render_openvex_json(
            components=_components(),
            findings=(finding,),
            author="Example Security Team",
            role="Product security",
            timestamp=TIMESTAMP,
        )
    )
    changed = _validate(
        render_openvex_json(
            components=_components(),
            findings=(finding,),
            author="Another Security Team",
            role="Product security",
            timestamp=TIMESTAMP,
        )
    )

    assert first == repeated
    assert first["timestamp"] == "2026-06-23T00:00:00Z"
    assert first["author"] == "Example Security Team"
    assert first["role"] == "Product security"
    assert first["@id"].startswith("urn:uuid:")
    assert changed["@id"] != first["@id"]


def test_openvex_uses_component_version_to_make_an_unversioned_product_purl_precise() -> None:
    component = replace(
        _components()[1],
        purl=PackageURL.from_string("pkg:pypi/django"),
    )
    finding = _finding(component=component)

    document = _validate(
        render_openvex_json(
            components=(component,),
            findings=(finding,),
            author="Example Security Team",
            timestamp=TIMESTAMP,
        )
    )

    assert document["statements"][0]["products"] == [
        {
            "@id": "pkg:pypi/django@1.2",
            "identifiers": {"purl": "pkg:pypi/django@1.2"},
        }
    ]


def test_openvex_rejects_a_product_without_any_version() -> None:
    component = replace(
        _components()[1],
        version=None,
        purl=PackageURL.from_string("pkg:pypi/django"),
    )
    finding = _finding(component=component)

    with pytest.raises(OpenVexRenderError, match="must include a version"):
        render_openvex_json(
            components=(component,),
            findings=(finding,),
            author="Example Security Team",
            timestamp=TIMESTAMP,
        )


@pytest.mark.parametrize("author", ("", " ", "\t"))
def test_openvex_rejects_empty_authors(author: str) -> None:
    with pytest.raises(OpenVexRenderError, match="nonempty author"):
        render_openvex_json(
            components=_components(),
            findings=(_finding(),),
            author=author,
            timestamp=TIMESTAMP,
        )


def test_openvex_renderer_rejects_empty_role() -> None:
    with pytest.raises(OpenVexRenderError, match="role must not be empty"):
        OpenVexJsonRenderer(author="Example Security Team", role=" ")


def test_openvex_rejects_empty_findings() -> None:
    with pytest.raises(OpenVexRenderError, match="at least one"):
        render_openvex_json(
            components=_components(),
            findings=(),
            author="Example Security Team",
            timestamp=TIMESTAMP,
        )


def test_openvex_rejects_unknown_component_refs() -> None:
    finding = replace(_finding(), component_ref="component:missing")

    with pytest.raises(OpenVexRenderError, match="unknown component"):
        render_openvex_json(
            components=_components(),
            findings=(finding,),
            author="Example Security Team",
            timestamp=TIMESTAMP,
        )


def test_openvex_rejects_finding_purl_mismatch() -> None:
    finding = replace(_finding(), purl="pkg:pypi/not-django@1.2")

    with pytest.raises(OpenVexRenderError, match="does not match"):
        render_openvex_json(
            components=_components(),
            findings=(finding,),
            author="Example Security Team",
            timestamp=TIMESTAMP,
        )


def test_openvex_rejects_affected_finding_without_explicit_action() -> None:
    finding = _finding(
        state=VexAnalysisState.EXPLOITABLE,
        detail="The vulnerable feature is reachable.",
    )

    with pytest.raises(OpenVexRenderError, match="requires an action_statement"):
        render_openvex_json(
            components=_components(),
            findings=(finding,),
            author="Example Security Team",
            timestamp=TIMESTAMP,
        )


def test_openvex_rejects_action_for_a_nonaffected_status() -> None:
    finding = _finding(action_statement="Upgrade to the next release.")

    with pytest.raises(OpenVexRenderError, match="only valid for an exploitable finding"):
        render_openvex_json(
            components=_components(),
            findings=(finding,),
            author="Example Security Team",
            timestamp=TIMESTAMP,
        )


@pytest.mark.parametrize(
    "state",
    (VexAnalysisState.FALSE_POSITIVE, VexAnalysisState.NOT_AFFECTED),
)
def test_openvex_requires_explicit_impact_for_not_affected_statuses(
    state: VexAnalysisState,
) -> None:
    finding = _finding(state=state, detail="This prose is not an impact statement.")

    with pytest.raises(OpenVexRenderError, match="require an impact_statement"):
        render_openvex_json(
            components=_components(),
            findings=(finding,),
            author="Example Security Team",
            timestamp=TIMESTAMP,
        )


def test_openvex_rejects_impact_for_an_affected_status() -> None:
    finding = _finding(
        state=VexAnalysisState.EXPLOITABLE,
        action_statement="Upgrade to the next release.",
        impact_statement="The vulnerable code is not reachable.",
    )

    with pytest.raises(OpenVexRenderError, match="only valid for a false_positive"):
        render_openvex_json(
            components=_components(),
            findings=(finding,),
            author="Example Security Team",
            timestamp=TIMESTAMP,
        )


def test_openvex_requires_fixed_version_for_resolved_findings() -> None:
    finding = _finding(state=VexAnalysisState.RESOLVED)

    with pytest.raises(OpenVexRenderError, match="require fixed_version"):
        render_openvex_json(
            components=_components(),
            findings=(finding,),
            author="Example Security Team",
            timestamp=TIMESTAMP,
        )


def test_openvex_rejects_fixed_version_that_does_not_match_product() -> None:
    finding = _finding(state=VexAnalysisState.RESOLVED, fixed_version="9.9")

    with pytest.raises(OpenVexRenderError, match="does not match product"):
        render_openvex_json(
            components=_components(),
            findings=(finding,),
            author="Example Security Team",
            timestamp=TIMESTAMP,
        )


def test_openvex_rejects_fixed_version_for_unresolved_finding() -> None:
    finding = _finding(fixed_version="1.2")

    with pytest.raises(OpenVexRenderError, match="only valid for a resolved finding"):
        render_openvex_json(
            components=_components(),
            findings=(finding,),
            author="Example Security Team",
            timestamp=TIMESTAMP,
        )


@pytest.mark.parametrize(
    ("field_name", "finding"),
    (
        ("id", replace(_finding(), id=" ")),
        ("source_name", replace(_finding(), source_name=" ")),
        ("source_url", replace(_finding(), source_url=" ")),
        ("analysis_detail", replace(_finding(), analysis_detail=" ")),
        ("description", replace(_finding(), description=" ")),
        ("action_statement", replace(_finding(), action_statement=" ")),
        (
            "impact_statement",
            replace(
                _finding(),
                analysis_state=VexAnalysisState.NOT_AFFECTED,
                impact_statement=" ",
            ),
        ),
        (
            "fixed_version",
            replace(
                _finding(),
                analysis_state=VexAnalysisState.RESOLVED,
                fixed_version=" ",
            ),
        ),
    ),
)
def test_openvex_rejects_empty_finding_text(
    field_name: str,
    finding: VulnerabilityFinding,
) -> None:
    with pytest.raises(OpenVexRenderError, match=field_name):
        render_openvex_json(
            components=_components(),
            findings=(finding,),
            author="Example Security Team",
            timestamp=TIMESTAMP,
        )


@pytest.mark.parametrize("revision", [False, True])
@pytest.mark.parametrize("field", ["description", "analysis_detail", "author", "role"])
def test_openvex_rejects_surrogates_before_serialization(revision: bool, field: str) -> None:
    finding = _finding()
    previous = None
    if revision:
        previous = api.OpenVexJsonRenderer("Team").render(
            components=_components(), findings=(finding,), timestamp=TIMESTAMP
        )
    metadata = {"author": "Team"}
    if field in {"author", "role"}:
        metadata[field] = "\ud800"
    else:
        finding = replace(finding, **{field: "\ud800"})
    with pytest.raises(api.OpenVexRenderError, match="UTF-8"):
        api.OpenVexJsonRenderer(**metadata, previous=previous).render(
            components=_components(), findings=(finding,), timestamp=TIMESTAMP
        )


def test_revision_translates_invalid_current_statements_even_if_author_changed() -> None:
    original = (GOLDEN_ROOT / "openvex-vex-all-analysis-states.json").read_text(encoding="utf-8")
    previous = PreviousOpenVex.parse(original)
    current = json.loads(original)
    current["author"] = "New author"
    current["statements"][0]["vulnerability"]["description"] = "\ud800"
    with pytest.raises(OpenVexRenderError, match="current OpenVEX statements"):
        previous.revise(current)


def test_revision_compares_effective_assertions_not_input_or_json_order() -> None:
    components = _components()
    one = replace(_finding(), description="Library parser error.")
    two = replace(one, component_ref=components[1].ref, purl=components[1].purl.to_string())
    other = replace(two, id="CVE-2026-0002", source_url="https://example.test/2")
    original = api.OpenVexJsonRenderer("Team", "Reviewer").render(
        components=components, findings=(one, two, other), timestamp=TIMESTAMP
    )
    document = _validate(original)
    statements = document["statements"]
    assert len(statements) == 2
    assert len(statements[0]["products"]) == 2
    statements.reverse()
    statements[1]["products"].reverse()
    for split in (False, True):
        if split:
            statements.append({**statements[1], "products": [statements[1]["products"].pop()]})
        previous = json.dumps(document)
        renderer = api.OpenVexJsonRenderer("Team", "Reviewer", previous=previous)
        assert renderer.render(components=components, findings=(other, two, one, one)) == original

    revised = renderer.render(
        components=components,
        findings=(other, one, replace(two, description="Different advisory text.")),
        timestamp=parse_timestamp("2026-06-24T03:00:00+03:00"),
    )
    revision = _validate(revised)
    assert len(revision["statements"]) == 3
    assert revision["@id"] == document["@id"]
    assert revision["timestamp"] == document["timestamp"]
    assert revision["last_updated"] == "2026-06-24T00:00:00Z"
    assert revision["version"] == 2
    with pytest.raises(api.OpenVexRenderError, match="predates"):
        api.OpenVexJsonRenderer("Team", previous=revised).render(
            components=components, findings=(one,), timestamp=TIMESTAMP
        )


@pytest.mark.parametrize("source_url", ["https://osv.dev/", "https://mirror.test/api/feed"])
def test_osv_provenance_is_not_an_advisory_even_for_one_finding(source_url: str) -> None:
    component = _components()[0]
    findings = findings_from_osv_results(
        components=(component,),
        results=[
            OsvQueryResult(
                purl=component.purl.to_string(),
                vulnerabilities=(OsvVulnerabilitySummary(id="CVE-1"),),
            )
        ],
        source_name="Test feed",
        source_url=source_url,
        analysis_detail="Checking.",
    )
    rendered = api.OpenVexJsonRenderer("Test").render(components=(component,), findings=findings)
    statement = _validate(rendered)["statements"][0]
    assert statement["vulnerability"] == {"name": "CVE-1"}
    assert source_url in statement["status_notes"]


@pytest.mark.parametrize(
    "source_url",
    ["https://VEXCALIBUR.dev/sources/local", "HTTPS://Vexcalibur.dev/sources/local/"],
)
def test_local_provider_url_stays_in_notes(tmp_path: Path, source_url: str) -> None:
    path = tmp_path / "findings.json"
    finding = {"id": "CVE-1", "component_ref": "component:django", "source_url": source_url}
    path.write_text(json.dumps({"findings": [finding]}), encoding="utf-8")
    rendered = generate_vex_from_local_findings(
        input_file=FIXTURE_ROOT / "sbom" / "cyclonedx-json-simple.json",
        findings_file=path,
        renderer=api.OpenVexJsonRenderer("Team"),
    )
    statement = _validate(rendered)["statements"][0]
    assert statement["vulnerability"] == {"name": "CVE-1"}
    assert source_url in statement["status_notes"]


def test_homepage_and_shared_urls_stay_in_notes() -> None:
    findings = (
        _finding(source_url="https://example.test/"),
        _finding(vulnerability_id="A", source_url="https://example.test/feed"),
        _finding(vulnerability_id="B", source_url="https://EXAMPLE.test/feed/"),
        _finding(
            vulnerability_id="C",
            source_url="https://example.test/custom",
        ),
    )
    rendered = api.OpenVexJsonRenderer("Test").render(
        components=_components(),
        findings=(*findings, replace(findings[-1], source_url_is_shared=True)),
    )
    statements = _validate(rendered)["statements"]
    assert len(statements) == len(findings)
    assert all("@id" not in item["vulnerability"] for item in statements)
    for finding in findings:
        assert any(finding.source_url in item["status_notes"] for item in statements)


@pytest.mark.parametrize(
    "document_id",
    [
        "",
        "relative/path",
        "https:///missing",
        "https://example.test/bad path",
        "https://user@example.test",
        "https://example.test:bad",
        "https://example.test/%GG",
        "urn:",
        "https://test/\n",
    ],
)
def test_explicit_id_must_be_safe_and_absolute(document_id: str) -> None:
    with pytest.raises(api.OpenVexRenderError, match="absolute IRI") as exc:
        api.OpenVexJsonRenderer("Test", document_id=document_id)
    assert "user@" not in str(exc.value)


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("@context", "https://example.test"),
        ("@id", "relative"),
        ("version", True),
        ("version", 0),
        ("version", 1.0),
        ("version", 2**63),
        ("author", " "),
        ("role", None),
        ("timestamp", "2026-01-01"),
        ("timestamp", "2026-02-30T00:00:00Z"),
        ("last_updated", "2000-01-01T00:00:00Z"),
        ("statements", []),
        ("statements", [{}]),
        ("unknown", "secret"),
    ],
)
def test_invalid_previous_metadata(field: str, value: object) -> None:
    data = json.loads((GOLDEN_ROOT / "openvex-vex-all-analysis-states.json").read_bytes())
    data[field] = value
    with pytest.raises(api.OpenVexRenderError, match="previous OpenVEX"):
        api.OpenVexJsonRenderer("Test", previous=json.dumps(data))


@pytest.mark.parametrize(
    "identifier",
    [
        "https://example.test/\ue000",
        "https://\uf8ff.example.test/",
        "https://example.test/#\ue000",
        "urn:example:\ufdd0",
        "https://example.test/?q=\ufff0",
        "https://example.test/\U00010000",
    ],
)
def test_schema_invalid_iris_are_rejected_for_new_and_previous_ids(identifier: str) -> None:
    assert not FormatChecker().conforms(identifier, "iri")
    with pytest.raises(api.OpenVexRenderError, match="absolute IRI"):
        api.OpenVexJsonRenderer("Team", document_id=identifier)
    with pytest.raises(api.OpenVexRenderError, match="absolute IRI"):
        api.OpenVexJsonRenderer("Team").render(
            components=_components(), findings=(_finding(source_url=identifier),)
        )
    for field in ("document", "vulnerability"):
        data = json.loads((GOLDEN_ROOT / "openvex-vex-all-analysis-states.json").read_bytes())
        target = data if field == "document" else data["statements"][0]["vulnerability"]
        target["@id"] = identifier
        with pytest.raises(api.OpenVexRenderError, match="previous OpenVEX"):
            api.OpenVexJsonRenderer("Team", previous=json.dumps(data))


def test_schema_valid_non_ascii_iri_allows_private_use_in_query() -> None:
    identifier = "https://example.test/caf\u00e9?key=\ue000"
    rendered = api.OpenVexJsonRenderer("Team", document_id=identifier).render(
        components=_components(), findings=(_finding(source_url=identifier),)
    )
    assert _validate(rendered)["@id"] == identifier
    api.OpenVexJsonRenderer("Team", previous=rendered)


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("vulnerability", {"name": " "}),
        ("vulnerability", None),
        ("products", [{}]),
        ("products", []),
        ("products", [None]),
        ("status", "unknown"),
        ("status", "affected"),
        ("justification", "unknown"),
        ("status_notes", None),
        ("unexpected", True),
    ],
)
def test_invalid_previous_statement(field: str, value: object) -> None:
    data = json.loads((GOLDEN_ROOT / "openvex-vex-all-analysis-states.json").read_bytes())
    data["statements"][0][field] = value
    with pytest.raises(api.OpenVexRenderError, match="previous OpenVEX"):
        api.OpenVexJsonRenderer("Test", previous=json.dumps(data))


def test_reject_duplicate_previous_assertion() -> None:
    data = json.loads((GOLDEN_ROOT / "openvex-vex-all-analysis-states.json").read_bytes())
    data["statements"].append(data["statements"][0])
    with pytest.raises(api.OpenVexRenderError, match="previous OpenVEX"):
        api.OpenVexJsonRenderer("Test", previous=json.dumps(data))


def test_revision_cannot_overflow_go_version() -> None:
    data = json.loads((GOLDEN_ROOT / "openvex-vex-all-analysis-states.json").read_bytes())
    data["version"] = 2**63 - 1
    renderer = api.OpenVexJsonRenderer("Test", previous=json.dumps(data))
    with pytest.raises(api.OpenVexRenderError, match="cannot be incremented"):
        renderer.render(components=_components(), findings=(_finding(),))


@pytest.mark.parametrize("change", ["legacy", "author", "tooling", "role", "evidence", "removal"])
def test_revise_changed_document_from_arbitrary_version(change: str) -> None:
    data = json.loads((GOLDEN_ROOT / "openvex-vex-all-analysis-states.json").read_bytes())
    author, role = data["author"], data["role"]
    data["version"] = 45
    data["timestamp"] = "2026-06-23T00:00:00.123Z"
    if change == "legacy":
        for statement in data["statements"]:
            statement["vulnerability"].pop("@id")
    elif change == "evidence":
        data["statements"][1]["action_statement"] = "Disable the feature."
    elif change == "removal":
        data["statements"].pop()
    else:
        data[change] = "Another publisher"
    renderer = api.OpenVexJsonRenderer(author, role, previous=json.dumps(data))
    result = api.generate_vex_from_local_findings_result(
        input_file=FIXTURE_ROOT / "sbom" / "cyclonedx-json-simple.json",
        findings_file=FIXTURE_ROOT / "findings" / "all-analysis-states.json",
        renderer=renderer,
        timestamp=parse_timestamp("2026-06-24T00:00:00Z"),
    )
    revision = _validate(result.rendered_document)
    assert revision["version"] == data["version"] + 1
    assert revision["timestamp"] == data["timestamp"]
    assert revision["@id"] == data["@id"]
    assert revision["last_updated"] == "2026-06-24T00:00:00Z"
