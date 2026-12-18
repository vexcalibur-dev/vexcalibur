"""The scan interchange format shared by the CLI and Python callers."""

from __future__ import annotations

import json
import unicodedata
from collections.abc import Iterable, Iterator
from io import StringIO
from typing import Annotated, Literal
from urllib.parse import urlparse

from packageurl import PackageURL
from pydantic import BaseModel, ConfigDict, Field, StrictBool, StrictInt, model_validator

from vexcalibur.json_boundary import strict_json_loads
from vexcalibur.limits import MAX_GENERATED_DOCUMENT_BYTES
from vexcalibur.sbom import MAX_COMPONENTS
from vexcalibur.sources.osv import DEFAULT_MAX_OSV_FINDINGS
from vexcalibur.url_policy import reject_url_userinfo

SCAN_RESULT_SCHEMA_VERSION = 1
MAX_SCAN_RESULT_BYTES = MAX_GENERATED_DOCUMENT_BYTES
_Text = Annotated[str, Field(min_length=1, max_length=65536)]
_Detail = Annotated[str, Field(min_length=1, max_length=1024)]
_Values = Annotated[tuple[_Detail, ...], Field(max_length=256, fail_fast=True)]


class ScanResultParseError(ValueError):
    """The input is not a supported scan result."""


class ScanOutputError(ValueError):
    """The scan cannot be represented within the output limits."""


def _canonical_purl(text: str) -> PackageURL:
    parsed = PackageURL.from_string(text)
    parts = (
        parsed.namespace,
        parsed.name,
        parsed.version,
        parsed.subpath,
        *parsed.qualifiers.values(),
    )
    if parsed.to_string() != text or any(
        part is not None and not part.isprintable() for part in parts
    ):
        raise ValueError("expected a canonical package URL with printable fields")
    return parsed


class _Record(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    def _json_row(self) -> str:
        return json.dumps(self.model_dump(), separators=(",", ":"))


class SkippedComponent(_Record):
    """A component that couldn't form a version-specific query."""

    component_ref: _Text | None
    name: _Text | None
    purl: _Text | None
    reason: Literal["missing_purl", "missing_version"]

    @model_validator(mode="after")
    def _check_reason(self) -> SkippedComponent:
        if self.reason == "missing_purl":
            if self.purl is not None:
                raise ValueError("unexpected package URL")
        else:
            if not self.purl or not self.component_ref:
                raise ValueError("missing component identity")
            if _canonical_purl(self.purl).version:
                raise ValueError("expected a canonical unversioned package URL")
        return self


def validate_skipped_refs(
    skipped: Iterable[SkippedComponent], component_refs: Iterable[str]
) -> None:
    """Reject repeated coverage identities, allowing anonymous skips."""
    seen = set(component_refs)
    for component in skipped:
        ref = component.component_ref
        if ref is None:
            continue
        if ref in seen:
            raise ValueError("duplicate component reference in scan coverage")
        seen.add(ref)


class ScanMatch(_Record):
    """One advisory for one installed component, without an exploitability assessment.

    The PURL always includes the installed version. Missing advisory data is
    None. An empty fixed_versions tuple means the source explicitly reports
    no fix, not just that it omitted a fixed version.
    """

    component_ref: _Text
    name: _Text
    purl: _Text
    version: _Text
    id: _Detail
    source_name: _Text
    source_url: _Text
    aliases: _Values | None
    severity: _Values | None
    fixed_versions: _Values | None

    @model_validator(mode="after")
    def _check_identity(self) -> ScanMatch:
        if _canonical_purl(self.purl).version != self.version:
            raise ValueError("expected a canonical PURL with the installed version")
        if (
            self.id != self.id.strip()
            or not self.id.isprintable()
            or not unicodedata.is_normalized("NFC", self.id)
        ):
            raise ValueError("expected a trimmed, printable NFC advisory ID")
        if any(not value.strip() for value in (self.version, self.component_ref, self.source_name)):
            raise ValueError("blank match identity")
        for values in (self.aliases, self.severity, self.fixed_versions):
            if values is not None and (
                len(set(values)) != len(values) or any(not v.strip() for v in values)
            ):
                raise ValueError("duplicate or empty advisory detail")
        reject_url_userinfo(self.source_url, field_name="source_url")
        url = urlparse(self.source_url)
        if (
            url.scheme not in {"http", "https"}
            or not url.hostname
            or any(c.isspace() or not c.isprintable() for c in self.source_url)
        ):
            raise ValueError("invalid source URL")
        _ = url.port
        return self


class ScanResult(_Record):
    """Matches and coverage for one inventory and finding source.

    Check complete before treating an empty match list as a negative result.
    Coverage describes the selected source, not the completeness of its data.
    """

    schema_version: StrictInt
    complete: StrictBool
    scanned_count: StrictInt = Field(gt=0, le=MAX_COMPONENTS)
    skipped: tuple[SkippedComponent, ...] = Field(max_length=MAX_COMPONENTS, fail_fast=True)
    matches: tuple[ScanMatch, ...] = Field(max_length=DEFAULT_MAX_OSV_FINDINGS, fail_fast=True)

    @model_validator(mode="after")
    def _check_coverage(self) -> ScanResult:
        if self.schema_version != SCAN_RESULT_SCHEMA_VERSION:
            raise ValueError("unsupported scan schema")
        if (
            self.complete == bool(self.skipped)
            or self.scanned_count + len(self.skipped) > MAX_COMPONENTS
        ):
            raise ValueError("inconsistent scan coverage")
        identities: dict[str, tuple[str, str]] = {}
        seen: set[tuple[str, str, str, str]] = set()
        for match in self.matches:
            identity = (match.purl, match.name)
            if identities.setdefault(match.component_ref, identity) != identity:
                raise ValueError("conflicting component identities")
            key = (match.component_ref, match.id, match.source_name, match.source_url)
            if key in seen:
                raise ValueError("duplicate scan match")
            seen.add(key)
        if len(identities) > self.scanned_count:
            raise ValueError("too many matched components")
        validate_skipped_refs(self.skipped, identities)
        return self

    def to_json(self) -> str:
        """Serialize the result as bounded ASCII JSON."""
        return _bounded_output(self._json_chunks())

    def _json_chunks(self) -> Iterator[str]:
        yield '{"schema_version":' + str(self.schema_version)
        yield ',"complete":' + json.dumps(self.complete)
        yield ',"scanned_count":' + str(self.scanned_count)
        for field, rows in (("skipped", self.skipped), ("matches", self.matches)):
            yield f',"{field}":['
            for index, row in enumerate(rows):
                if index:
                    yield ","
                yield row._json_row()
            yield "]"
        yield "}"


def bounded_matches(matches: Iterator[ScanMatch]) -> Iterator[ScanMatch]:
    """Stop large repeated PURLs or advisory data before retaining the expanded rows."""
    remaining = MAX_SCAN_RESULT_BYTES
    for match in matches:
        remaining -= len(match._json_row())
        if remaining < 0:
            raise ScanOutputError("scan matches exceed the byte limit")
        yield match


def parse_scan_result(serialized: str | bytes) -> ScanResult:
    """Read schema 1 JSON. Raise ScanResultParseError on invalid or oversized input."""
    if not isinstance(serialized, (str, bytes)) or len(serialized) > MAX_SCAN_RESULT_BYTES:
        raise ScanResultParseError("expected bounded scan JSON")
    try:
        data = serialized.encode() if isinstance(serialized, str) else serialized
        if len(data) > MAX_SCAN_RESULT_BYTES:
            raise ValueError("scan result exceeds size limit")
        raw = strict_json_loads(data)
        if not isinstance(raw, dict) or raw.keys() != ScanResult.model_fields.keys():
            raise ValueError("unexpected scan fields")
        for field, limit in (("matches", DEFAULT_MAX_OSV_FINDINGS), ("skipped", MAX_COMPONENTS)):
            rows = raw[field]
            if not isinstance(rows, list) or len(rows) > limit:
                raise ValueError("invalid scan array")
        result = ScanResult.model_validate(raw)
        result.to_json()
        return result
    except ValueError:
        raise ScanResultParseError("invalid or unsupported scan result") from None


def _bounded_output(chunks: Iterator[str]) -> str:
    # Both serializers escape non-ASCII text. Count the final CLI newline too.
    output = StringIO()
    for chunk in chunks:
        if output.tell() + len(chunk) + 1 > MAX_SCAN_RESULT_BYTES:
            raise ScanOutputError("scan output exceeds the byte limit")
        output.write(chunk)
    return output.getvalue()


def _cell(value: str) -> str:
    return json.dumps(value)[1:-1].replace("|", r"\u007c")


def _details(values: tuple[str, ...] | None) -> str:
    if values is None:
        return "unknown"
    return ", ".join(_cell(v) for v in values) or "none"


def _table_lines(result: ScanResult) -> Iterator[str]:
    coverage = "complete" if result.complete else "incomplete"
    yield (
        f"Coverage: {coverage} | {result.scanned_count} scanned | "
        f"{len(result.skipped)} skipped | {len(result.matches)} matches"
    )
    for skip in result.skipped:
        yield (
            f"\nSkipped: {_cell(skip.component_ref or '-')}  {_cell(skip.name or '-')}  "
            f"{_cell(skip.purl or '-')}  {skip.reason}"
        )
    if not result.matches:
        yield "\nNo matches for scanned components."
        return
    # A single long value must not multiply the padding on every other row.
    widths = [0] * 8
    for row in _table_rows(result):
        for index, cell in enumerate(row):
            widths[index] = max(widths[index], min(48, len(cell)))
    for row in _table_rows(result):
        yield (
            "\n"
            + " | ".join(
                cell.ljust(width) for cell, width in zip(row, widths, strict=True)
            ).rstrip()
        )


def _table_rows(result: ScanResult) -> Iterator[tuple[str, ...]]:
    yield (
        "Package (PURL)",
        "Component",
        "Version",
        "Advisory",
        "Source",
        "Aliases",
        "Severity",
        "Fixed versions",
    )
    for match in result.matches:
        yield (
            _cell(match.purl),
            _cell(match.component_ref),
            _cell(match.version),
            _cell(match.id),
            _cell(match.source_name),
            _details(match.aliases),
            _details(match.severity),
            _details(match.fixed_versions),
        )


def scan_table(result: ScanResult) -> str:
    """Escape terminal controls without letting a renderer interpret markup."""
    return _bounded_output(_table_lines(result))
