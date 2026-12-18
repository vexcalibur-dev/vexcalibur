"""Native OpenVEX 0.2.0 document generation."""

from __future__ import annotations

import json
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timezone
from urllib.parse import urlsplit
from uuid import NAMESPACE_URL, uuid5

from packageurl import PackageURL

from vexcalibur.document import (
    VexAssertion,
    VexDocument,
    analysis_state,
    product_purl,
    validate_vex_document,
    versioned_product_purl,
    vex_document_from_findings,
)
from vexcalibur.domain import ComponentIdentity, VexAnalysisState, VulnerabilityFinding
from vexcalibur.openvex_revision import (
    OPENVEX_CONTEXT,
    PreviousOpenVex,
    validate_iri,
)
from vexcalibur.openvex_revision import (
    OPENVEX_SPEC_VERSION as OPENVEX_SPEC_VERSION,
)
from vexcalibur.openvex_revision import (
    OpenVexRenderError as OpenVexRenderError,
)
from vexcalibur.render import VexRenderError
from vexcalibur.render_budget import enforce_builtin_render_input_budget
from vexcalibur.url_policy import source_url_identity

OPENVEX_TOOLING = "Vexcalibur"

_STATUS_BY_STATE = {
    VexAnalysisState.RESOLVED: "fixed",
    VexAnalysisState.EXPLOITABLE: "affected",
    VexAnalysisState.IN_TRIAGE: "under_investigation",
    VexAnalysisState.FALSE_POSITIVE: "not_affected",
    VexAnalysisState.NOT_AFFECTED: "not_affected",
}


@dataclass(frozen=True, order=True)
class _OpenVexGroupKey:
    vulnerability_id: str
    source_name: str
    source_url: str
    analysis_state: str
    analysis_detail: str
    action_statement: str
    impact_statement: str
    justification: str
    fixed_version: str
    modified: str
    description: str


_OpenVexAssertionKey = tuple[_OpenVexGroupKey, str, str]


@dataclass(frozen=True)
class OpenVexJsonRenderer:
    """Render OpenVEX 0.2.0 JSON for one document author.

    Attributes:
        author: Document author identifier. OpenVEX recommends an IRI.
        role: Optional human-readable author role.
        document_id: Absolute IRI to use instead of a generated document ID.
        previous: JSON text of the previous OpenVEX document, not a filename.

    Raises:
        OpenVexRenderError: Invalid metadata, unsupported previous document, or conflicting IDs.
    """

    author: str
    role: str | None = None
    document_id: str | None = field(default=None, kw_only=True)
    previous: str | None = field(default=None, kw_only=True, repr=False)
    _revision: PreviousOpenVex | None = field(default=None, init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        author, role = _validate_document_metadata(author=self.author, role=self.role)
        object.__setattr__(self, "author", author)
        object.__setattr__(self, "role", role)
        if self.document_id is not None:
            validate_iri(self.document_id, field="document ID")
        if self.previous is not None:
            revision = PreviousOpenVex.parse(self.previous)
            if self.document_id is not None and self.document_id != revision.document_id:
                raise OpenVexRenderError("OpenVEX document ID does not match previous @id")
            object.__setattr__(self, "_revision", revision)

    def render(
        self,
        *,
        components: tuple[ComponentIdentity, ...],
        findings: tuple[VulnerabilityFinding, ...],
        timestamp: datetime | None = None,
    ) -> str:
        """Adapt provider findings and return OpenVEX 0.2.0 JSON.

        Args:
            components: Components available to the document.
            findings: Findings associated with those components.
            timestamp: Issue or revision time, or ``None`` to use current UTC.

        Returns:
            Serialized OpenVEX 0.2.0 JSON.

        Raises:
            OpenVexRenderError: The values cannot form a valid document.
        """
        if type(self)._render_document is OpenVexJsonRenderer._render_document:
            enforce_builtin_render_input_budget(
                components=components,
                findings=findings,
                component_purl_copies=1,
                finding_component_purl_copies=2,
                additional_text=(
                    self.author,
                    self.role,
                    self._revision.document_id if self._revision else self.document_id,
                    self._revision.timestamp if self._revision else None,
                    self._revision.last_updated if self._revision else None,
                ),
            )
        try:
            document = vex_document_from_findings(components=components, findings=findings)
        except VexRenderError as exc:
            raise OpenVexRenderError(str(exc)) from exc
        return self._render_document(
            document=document,
            timestamp=timestamp,
        )

    def _render_document(
        self,
        *,
        document: VexDocument,
        timestamp: datetime | None = None,
    ) -> str:
        """Return deterministic OpenVEX 0.2.0 JSON for a VEX document."""
        return _render_openvex_document(
            document=document,
            author=self.author,
            role=self.role,
            document_id=self.document_id,
            previous=self._revision,
            timestamp=_normalize_timestamp(timestamp or datetime.now(tz=timezone.utc)),
        )


def render_openvex_json(
    *,
    components: tuple[ComponentIdentity, ...],
    findings: tuple[VulnerabilityFinding, ...],
    author: str,
    role: str | None = None,
    document_id: str | None = None,
    previous: str | None = None,
    timestamp: datetime | None = None,
) -> str:
    """Render deterministic OpenVEX 0.2.0 JSON."""
    return OpenVexJsonRenderer(
        author=author, role=role, document_id=document_id, previous=previous
    ).render(
        components=components,
        findings=findings,
        timestamp=timestamp,
    )


def _render_openvex_document(
    *,
    document: VexDocument,
    author: str,
    role: str | None,
    document_id: str | None,
    previous: PreviousOpenVex | None,
    timestamp: datetime,
) -> str:
    try:
        validate_vex_document(document)
    except VexRenderError as exc:
        raise OpenVexRenderError(str(exc)) from exc
    canonical_assertions = _canonical_assertions(document.assertions)
    if not canonical_assertions:
        msg = "OpenVEX output requires at least one vulnerability finding"
        raise OpenVexRenderError(msg)

    _validate_assertions(canonical_assertions)
    _validate_no_overlapping_assertions(canonical_assertions)
    advisory_urls = _advisory_urls(document.assertions)

    openvex_document: dict[str, object] = {
        "@context": OPENVEX_CONTEXT,
        "author": author,
        "statements": [
            _statement(
                group_key=group_key,
                assertions=group_assertions,
                include_url=group_key.source_url in advisory_urls,
            )
            for group_key, group_assertions in _group_assertions(canonical_assertions)
        ],
        "timestamp": _format_timestamp(timestamp),
        "tooling": OPENVEX_TOOLING,
        "version": 1,
    }
    if role is not None:
        openvex_document["role"] = role

    if previous is not None:
        previous.revise(openvex_document)
    elif document_id is not None:
        openvex_document["@id"] = document_id
    else:
        canonical = json.dumps(openvex_document, sort_keys=True, separators=(",", ":"))
        openvex_document["@id"] = (
            f"urn:uuid:{uuid5(NAMESPACE_URL, f'https://vexcalibur.dev/openvex/{canonical}')}"
        )
    return f"{json.dumps(openvex_document, indent=2, sort_keys=True)}\n"


def _advisory_urls(assertions: tuple[VexAssertion, ...]) -> set[str]:
    """Keep provider homepages and URLs shared across advisories in status notes only."""
    names: dict[str, str] = {}
    keys: dict[str, str] = {}
    shared: set[str] = set()
    for assertion in assertions:
        vulnerability = assertion.vulnerability
        url = vulnerability.source_url
        validate_iri(url, field="source_url")
        parts = urlsplit(url)
        key = source_url_identity(parts)
        keys[url] = key
        if (
            vulnerability.source_url_is_shared
            or not (parts.path.strip("/") or parts.query or parts.fragment)
            or names.setdefault(key, vulnerability.id) != vulnerability.id
        ):
            shared.add(key)
    return {url for url, key in keys.items() if key not in shared}


def _statement(
    *,
    group_key: _OpenVexGroupKey,
    assertions: tuple[VexAssertion, ...],
    include_url: bool,
) -> dict[str, object]:
    state = VexAnalysisState(group_key.analysis_state)
    detail = group_key.analysis_detail
    action_statement = group_key.action_statement or None
    impact_statement = group_key.impact_statement or None
    fixed_version = group_key.fixed_version or None
    modified = group_key.modified or None
    product_purls = sorted({versioned_product_purl(assertion.product) for assertion in assertions})
    vulnerability = {"name": group_key.vulnerability_id}
    if include_url:
        vulnerability["@id"] = group_key.source_url
    if group_key.description:
        vulnerability["description"] = group_key.description
    statement: dict[str, object] = {
        "products": [{"@id": purl, "identifiers": {"purl": purl}} for purl in product_purls],
        "status": _STATUS_BY_STATE[state],
        "status_notes": _status_notes(
            detail=detail,
            source_name=group_key.source_name,
            source_url=group_key.source_url,
            state=state,
            fixed_version=fixed_version,
            modified=modified,
        ),
        "vulnerability": vulnerability,
    }
    if state in {VexAnalysisState.FALSE_POSITIVE, VexAnalysisState.NOT_AFFECTED}:
        if impact_statement is None and not group_key.justification:
            msg = (
                f"OpenVEX not_affected statement {group_key.vulnerability_id!r} requires "
                "an impact_statement that explains why the product is not affected"
            )
            raise OpenVexRenderError(msg)
        if impact_statement is not None:
            statement["impact_statement"] = impact_statement
        if group_key.justification:
            statement["justification"] = group_key.justification
    elif state is VexAnalysisState.EXPLOITABLE:
        if action_statement is None:
            msg = (
                f"OpenVEX affected statement {group_key.vulnerability_id!r} requires "
                "an action_statement that describes remediation or mitigation"
            )
            raise OpenVexRenderError(msg)
        statement["action_statement"] = action_statement
    return statement


def _group_assertions(
    assertions: tuple[VexAssertion, ...],
) -> tuple[tuple[_OpenVexGroupKey, tuple[VexAssertion, ...]], ...]:
    grouped: dict[_OpenVexGroupKey, list[VexAssertion]] = defaultdict(list)
    for assertion in assertions:
        key = _assertion_group_key(assertion)
        grouped[key].append(assertion)
    return tuple((key, tuple(grouped[key])) for key in sorted(grouped))


def _assertion_group_key(assertion: VexAssertion) -> _OpenVexGroupKey:
    vulnerability = assertion.vulnerability
    return _OpenVexGroupKey(
        vulnerability_id=vulnerability.id,
        source_name=vulnerability.source_name,
        source_url=vulnerability.source_url,
        description=vulnerability.description or "",
        analysis_state=analysis_state(assertion).value,
        analysis_detail=assertion.analysis_detail,
        action_statement=assertion.action_statement or "",
        impact_statement=assertion.impact_statement or "",
        justification=assertion.justification.value if assertion.justification else "",
        fixed_version=assertion.fixed_version or "",
        modified=(
            _format_timestamp(assertion.source_record_modified_at)
            if assertion.source_record_modified_at is not None
            else ""
        ),
    )


def _canonical_assertions(
    assertions: tuple[VexAssertion, ...],
) -> tuple[VexAssertion, ...]:
    canonical: dict[_OpenVexAssertionKey, VexAssertion] = {}
    try:
        for assertion in sorted(assertions, key=_openvex_assertion_key):
            canonical.setdefault(_openvex_assertion_key(assertion), assertion)
    except (AttributeError, ValueError, VexRenderError) as exc:
        msg = "OpenVEX findings contain an unsupported analysis state or timestamp"
        raise OpenVexRenderError(msg) from exc
    return tuple(canonical.values())


def _openvex_assertion_key(assertion: VexAssertion) -> _OpenVexAssertionKey:
    return (
        _assertion_group_key(assertion),
        assertion.product.key,
        product_purl(assertion.product).to_string(),
    )


def _validate_utf8(value: str, field_name: str) -> None:
    try:
        value.encode("utf-8")
    except UnicodeEncodeError:
        raise OpenVexRenderError(f"OpenVEX {field_name} must be valid UTF-8 text") from None


def _validate_finding_text(value: str, field_name: str) -> None:
    if not value.strip():
        raise OpenVexRenderError(f"OpenVEX finding {field_name} must not be empty")
    _validate_utf8(value, field_name)


def _validate_assertions(assertions: tuple[VexAssertion, ...]) -> None:
    for assertion in assertions:
        vulnerability = assertion.vulnerability
        for field_name, value in (
            ("id", vulnerability.id),
            ("source_name", vulnerability.source_name),
            ("source_url", vulnerability.source_url),
            ("analysis_detail", assertion.analysis_detail),
        ):
            _validate_finding_text(value, field_name)
        for field_name, optional_text in (
            ("description", vulnerability.description),
            ("action_statement", assertion.action_statement),
            ("impact_statement", assertion.impact_statement),
            ("fixed_version", assertion.fixed_version),
        ):
            if optional_text is not None:
                _validate_finding_text(optional_text, field_name)

        emitted_purl = versioned_product_purl(assertion.product)
        product_version = PackageURL.from_string(emitted_purl).version
        if product_version is None or not product_version.strip():
            msg = (
                f"OpenVEX product PURL {emitted_purl!r} must include a version to avoid "
                "applying an assertion to every package version"
            )
            raise OpenVexRenderError(msg)
        state = analysis_state(assertion)
        if assertion.action_statement is not None and state is not VexAnalysisState.EXPLOITABLE:
            msg = "OpenVEX action_statement is only valid for an exploitable finding"
            raise OpenVexRenderError(msg)
        if state in {
            VexAnalysisState.FALSE_POSITIVE,
            VexAnalysisState.NOT_AFFECTED,
        }:
            if assertion.impact_statement is None and assertion.justification is None:
                msg = "OpenVEX false_positive and not_affected findings require an impact_statement"
                raise OpenVexRenderError(msg)
        elif assertion.impact_statement is not None:
            msg = (
                "OpenVEX impact_statement is only valid for a false_positive or "
                "not_affected finding"
            )
            raise OpenVexRenderError(msg)

        if state is VexAnalysisState.RESOLVED:
            _validate_fixed_version(assertion)
        elif assertion.fixed_version is not None:
            msg = "OpenVEX fixed_version is only valid for a resolved finding"
            raise OpenVexRenderError(msg)


def _validate_fixed_version(assertion: VexAssertion) -> None:
    if assertion.fixed_version is None:
        msg = (
            "OpenVEX resolved findings require fixed_version to confirm that the "
            "identified product contains a fix"
        )
        raise OpenVexRenderError(msg)
    emitted_purl = versioned_product_purl(assertion.product)
    product_version = PackageURL.from_string(emitted_purl).version
    if product_version != assertion.fixed_version:
        msg = (
            f"OpenVEX fixed_version {assertion.fixed_version!r} does not match product "
            f"{emitted_purl!r} version {product_version!r}"
        )
        raise OpenVexRenderError(msg)


def _validate_no_overlapping_assertions(assertions: tuple[VexAssertion, ...]) -> None:
    effective_assertions: dict[tuple[str, str], _OpenVexGroupKey] = {}
    for assertion in assertions:
        product = versioned_product_purl(assertion.product)
        assertion_key = (assertion.vulnerability.id, product)
        group_key = _assertion_group_key(assertion)
        previous = effective_assertions.setdefault(assertion_key, group_key)
        if previous != group_key:
            msg = (
                "OpenVEX findings contain overlapping assertions for vulnerability "
                f"{assertion.vulnerability.id!r} and product {product!r}"
            )
            raise OpenVexRenderError(msg)


def _validate_document_metadata(*, author: str, role: str | None) -> tuple[str, str | None]:
    _validate_utf8(author, "author")
    normalized_author = author.strip()
    if not normalized_author:
        msg = "OpenVEX output requires a nonempty author"
        raise OpenVexRenderError(msg)
    if role is None:
        return normalized_author, None
    _validate_utf8(role, "role")
    normalized_role = role.strip()
    if not normalized_role:
        msg = "OpenVEX author role must not be empty"
        raise OpenVexRenderError(msg)
    return normalized_author, normalized_role


def _status_notes(
    *,
    detail: str,
    source_name: str,
    source_url: str,
    state: VexAnalysisState,
    fixed_version: str | None,
    modified: str | None,
) -> str:
    notes = [
        f"Analysis detail: {detail}",
        f"Source: {source_name} ({source_url})",
        f"Original Vexcalibur analysis state: {state.value}",
    ]
    if fixed_version is not None:
        notes.append(f"Confirmed fixed product version: {fixed_version}")
    if modified is not None:
        notes.append(f"Source record modified: {modified}")
    return "\n".join(notes)


def _normalize_timestamp(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def _format_timestamp(value: datetime) -> str:
    return _normalize_timestamp(value).isoformat().replace("+00:00", "Z")
