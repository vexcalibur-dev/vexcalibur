import json
from dataclasses import replace
from datetime import datetime
from pathlib import Path

import pytest
from cyclonedx.output import OutputFormat, SchemaVersion
from cyclonedx.validation import make_schemabased_validator

from vexcalibur.document import VexDocument, vex_document_from_findings
from vexcalibur.domain import (
    ComponentIdentity,
    VexAnalysisState,
    VexJustification,
    VexRemediationCategory,
    VulnerabilityFinding,
)
from vexcalibur.sbom import load_cyclonedx_json
from vexcalibur.sources.osv import (
    OsvQueryResult,
    OsvVulnerabilitySummary,
    findings_from_osv_results,
)
from vexcalibur.vex import (
    CycloneDxJsonRenderer,
    VexRenderError,
    parse_timestamp,
    render_cyclonedx_vex_json,
)

FIXTURE_ROOT = Path(__file__).parent / "fixtures" / "sbom"
GOLDEN_ROOT = Path(__file__).parent / "golden"
VALIDATOR = make_schemabased_validator(OutputFormat.JSON, SchemaVersion.V1_6)


def test_cyclonedx_justification_groups(caplog: pytest.LogCaptureFixture) -> None:
    components = load_cyclonedx_json(FIXTURE_ROOT / "cyclonedx-json-simple.json")
    finding = VulnerabilityFinding(
        id="CVE-2026-0001",
        source_name="Review",
        source_url="https://example.test",
        component_ref=components[0].ref,
        purl=components[0].purl.to_string(),
        modified=None,
        analysis_state=VexAnalysisState.NOT_AFFECTED,
        analysis_detail="Existing detail.",
    )
    generated = render_cyclonedx_vex_json(
        components=components,
        findings=tuple(replace(finding, justification=r) for r in VexJustification),
    )
    assert VALIDATOR.validate_str(generated) is None
    vulns = json.loads(generated)["vulnerabilities"]
    assert len({v["bom-ref"] for v in vulns}) == 5
    analyses = [v["analysis"] for v in vulns]
    assert {a["justification"] for a in analyses if "justification" in a} == {
        "code_not_present",
        "code_not_reachable",
    }
    for reason in (
        "component_not_present",
        "inline_mitigations_already_exist",
        "vulnerable_code_cannot_be_controlled_by_adversary",
    ):
        assert reason in caplog.text
        assert f"Existing detail.\nJustification: {reason}" in {a["detail"] for a in analyses}


def test_render_cyclonedx_vex_json_matches_golden_and_schema() -> None:
    components = load_cyclonedx_json(FIXTURE_ROOT / "cyclonedx-json-simple.json")
    results = [
        OsvQueryResult(
            purl="pkg:npm/minimist@0.0.8",
            vulnerabilities=(
                OsvVulnerabilitySummary(
                    id="GHSA-minimist-0001",
                    modified=parse_timestamp("2026-01-02T00:00:00Z"),
                ),
            ),
        ),
        OsvQueryResult(
            purl="pkg:pypi/django@1.2",
            vulnerabilities=(
                OsvVulnerabilitySummary(
                    id="GHSA-django-0001",
                    modified=parse_timestamp("2026-01-01T00:00:00Z"),
                ),
            ),
        ),
    ]

    generated = render_cyclonedx_vex_json(
        components=components,
        findings=findings_from_osv_results(
            components=components,
            results=results,
            source_name="OSV",
            source_url="https://osv.dev/",
            analysis_detail="Detected by OSV; manual exploitability analysis required.",
        ),
        timestamp=parse_timestamp("2026-06-23T00:00:00Z"),
    )

    assert generated == (GOLDEN_ROOT / "cyclonedx-vex-simple.json").read_text(encoding="utf-8")
    assert VALIDATOR.validate_str(generated) is None


def test_cyclonedx_compatibility_renderer_adapts_then_delegates() -> None:
    components = load_cyclonedx_json(FIXTURE_ROOT / "cyclonedx-json-simple.json")
    finding = VulnerabilityFinding(
        id="GHSA-test-0001",
        source_name="OSV",
        source_url="https://osv.dev/",
        component_ref=components[0].ref,
        purl=components[0].purl.to_string(),
    )
    timestamp = parse_timestamp("2026-06-23T00:00:00Z")
    received: dict[str, object] = {}

    class RecordingRenderer(CycloneDxJsonRenderer):
        def _render_document(
            self,
            *,
            document: VexDocument,
            timestamp: datetime | None = None,
        ) -> str:
            received.update(document=document, timestamp=timestamp)
            return "rendered-document"

    rendered = RecordingRenderer().render(
        components=components,
        findings=(finding,),
        timestamp=timestamp,
    )

    assert rendered == "rendered-document"
    assert received["timestamp"] == timestamp
    document = received["document"]
    assert isinstance(document, VexDocument)
    assert document.assertions[0].product.key == components[0].ref


def test_render_cyclonedx_vex_json_supports_all_analysis_states() -> None:
    components = load_cyclonedx_json(FIXTURE_ROOT / "cyclonedx-json-simple.json")

    states = (
        VexAnalysisState.RESOLVED,
        VexAnalysisState.EXPLOITABLE,
        VexAnalysisState.IN_TRIAGE,
        VexAnalysisState.FALSE_POSITIVE,
        VexAnalysisState.NOT_AFFECTED,
    )
    for state in states:
        finding = VulnerabilityFinding(
            id="GHSA-test-0001",
            source_name="OSV",
            source_url="https://osv.dev/",
            component_ref="component:django",
            purl="pkg:pypi/django@1.2",
            analysis_state=state,
            analysis_detail="Reviewed by test.",
        )

        generated = render_cyclonedx_vex_json(
            components=components,
            findings=(finding,),
            timestamp=parse_timestamp("2026-06-23T00:00:00Z"),
        )

        assert f'"state": "{state.value}"' in generated
        assert VALIDATOR.validate_str(generated) is None


def test_render_cyclonedx_vex_json_ignores_openvex_only_fields_when_deduplicating() -> None:
    components = load_cyclonedx_json(FIXTURE_ROOT / "cyclonedx-json-simple.json")
    finding = VulnerabilityFinding(
        id="GHSA-test-0001",
        source_name="OSV",
        source_url="https://osv.dev/",
        component_ref="component:django",
        purl="pkg:pypi/django@1.2",
        analysis_state=VexAnalysisState.IN_TRIAGE,
        analysis_detail="Reviewed by test.",
    )
    timestamp = parse_timestamp("2026-06-23T00:00:00Z")

    generated = render_cyclonedx_vex_json(
        components=components,
        findings=(finding,),
        timestamp=timestamp,
    )
    generated_with_openvex_fields = render_cyclonedx_vex_json(
        components=components,
        findings=(
            finding,
            replace(finding, action_statement="Upgrade the component."),
            replace(finding, impact_statement="The vulnerable code is unreachable."),
            replace(finding, fixed_version="1.2"),
            replace(finding, remediation_category=VexRemediationCategory.WORKAROUND),
        ),
        timestamp=timestamp,
    )

    assert generated_with_openvex_fields == generated


def test_render_cyclonedx_vex_json_uses_source_qualified_vulnerability_bom_refs() -> None:
    component = ComponentIdentity(
        ref="component:demo",
        name="demo",
        version="0.0.8",
        purl=load_cyclonedx_json(FIXTURE_ROOT / "cyclonedx-json-simple.json")[0].purl,
    )
    findings = (
        VulnerabilityFinding(
            id="CVE-2026-0001",
            source_name="OSV",
            source_url="https://osv.dev/",
            component_ref=component.ref,
            purl=component.purl.to_string(),
        ),
        VulnerabilityFinding(
            id="CVE-2026-0001",
            source_name="Example Source",
            source_url="https://example.com/vulns",
            component_ref=component.ref,
            purl=component.purl.to_string(),
        ),
    )

    generated = render_cyclonedx_vex_json(
        components=(component,),
        findings=findings,
        timestamp=parse_timestamp("2026-06-23T00:00:00Z"),
    )

    vulnerabilities = json.loads(generated)["vulnerabilities"]
    assert len({vulnerability["bom-ref"] for vulnerability in vulnerabilities}) == 2


def test_render_cyclonedx_vex_json_uses_analysis_qualified_vulnerability_bom_refs() -> None:
    component = ComponentIdentity(
        ref="component:demo",
        name="demo",
        version="0.0.8",
        purl=load_cyclonedx_json(FIXTURE_ROOT / "cyclonedx-json-simple.json")[0].purl,
    )
    findings = (
        VulnerabilityFinding(
            id="CVE-2026-0001",
            source_name="OSV",
            source_url="https://osv.dev/",
            component_ref=component.ref,
            purl=component.purl.to_string(),
            analysis_state=VexAnalysisState.IN_TRIAGE,
            analysis_detail="Needs review.",
        ),
        VulnerabilityFinding(
            id="CVE-2026-0001",
            source_name="OSV",
            source_url="https://osv.dev/",
            component_ref=component.ref,
            purl=component.purl.to_string(),
            analysis_state=VexAnalysisState.NOT_AFFECTED,
            analysis_detail="Reviewed and not affected.",
        ),
    )

    generated = render_cyclonedx_vex_json(
        components=(component,),
        findings=findings,
        timestamp=parse_timestamp("2026-06-23T00:00:00Z"),
    )

    vulnerabilities = json.loads(generated)["vulnerabilities"]
    assert len({vulnerability["bom-ref"] for vulnerability in vulnerabilities}) == 2
    assert VALIDATOR.validate_str(generated) is None


def test_render_cyclonedx_vex_json_rejects_unknown_component_refs() -> None:
    component = ComponentIdentity(
        ref="component:demo",
        name="demo",
        version="0.0.8",
        purl=load_cyclonedx_json(FIXTURE_ROOT / "cyclonedx-json-simple.json")[0].purl,
    )
    finding = VulnerabilityFinding(
        id="CVE-2026-0001",
        source_name="OSV",
        source_url="https://osv.dev/",
        component_ref="component:missing",
        purl=component.purl.to_string(),
    )

    with pytest.raises(VexRenderError, match="component:missing"):
        render_cyclonedx_vex_json(
            components=(component,),
            findings=(finding,),
            timestamp=parse_timestamp("2026-06-23T00:00:00Z"),
        )


def test_render_cyclonedx_vex_json_without_findings_is_schema_valid() -> None:
    generated = render_cyclonedx_vex_json(
        components=load_cyclonedx_json(FIXTURE_ROOT / "cyclonedx-json-simple.json"),
        findings=(),
        timestamp=parse_timestamp("2026-06-23T00:00:00Z"),
    )

    assert VALIDATOR.validate_str(generated) is None


@pytest.mark.parametrize(
    "source_url",
    (
        "https://audit-user@example.test/advisory",
        "https://audit-user:super-secret@example.test/advisory",  # pragma: allowlist secret
        "https://audit%2Duser:super%2Dsecret@example.test/advisory",  # pragma: allowlist secret
    ),
)
def test_cyclonedx_renderer_rejects_source_url_userinfo_without_echoing_it(
    source_url: str,
) -> None:
    components = load_cyclonedx_json(FIXTURE_ROOT / "cyclonedx-json-simple.json")
    finding = VulnerabilityFinding(
        id="CVE-2026-0001",
        source_name="Internal Review",
        source_url=source_url,
        component_ref=components[0].ref,
        purl=components[0].purl.to_string(),
    )

    with pytest.raises(VexRenderError, match="must not include userinfo") as captured:
        render_cyclonedx_vex_json(components=components, findings=(finding,))

    assert "audit" not in str(captured.value)


def test_cyclonedx_document_renderer_rejects_conflicting_product_version() -> None:
    components = load_cyclonedx_json(FIXTURE_ROOT / "cyclonedx-json-simple.json")
    finding = VulnerabilityFinding(
        id="CVE-2026-0001",
        source_name="Internal Review",
        source_url="https://security.example.test/advisory",
        component_ref=components[0].ref,
        purl=components[0].purl.to_string(),
    )
    document = vex_document_from_findings(components=components, findings=(finding,))
    product = replace(document.products[0], version="9.9")
    document = replace(
        document,
        products=(product,),
        assertions=(replace(document.assertions[0], product=product),),
    )

    with pytest.raises(VexRenderError, match="conflicting version identity"):
        CycloneDxJsonRenderer()._render_document(document=document)
