"""Package-scoped advisory metadata for OSV scans."""

from __future__ import annotations

import re
from collections import defaultdict
from collections.abc import Iterator
from typing import Annotated

from packageurl import PackageURL
from pydantic import BaseModel, Field

from vexcalibur.domain import ComponentIdentity, VulnerabilityFinding
from vexcalibur.sources.osv import OsvResponseError, OsvSource

_Value = Annotated[str, Field(min_length=1, max_length=1024)]
_MAX_ADVISORY_RECORDS = 4_096
_MAX_SEVERITIES = 256
_PackageKey = str | tuple[str, str]
_ECOSYSTEMS = {
    "cargo": "crates.io",
    "gem": "RubyGems",
    "golang": "Go",
    "maven": "Maven",
    "npm": "npm",
    "nuget": "NuGet",
    "pypi": "PyPI",
}


def _check_advisory_size(raw: dict[str, object]) -> None:
    """Count records across sibling lists before allocating any nested models."""
    remaining = _MAX_ADVISORY_RECORDS

    def records(parent: dict[str, object], field: str) -> list[dict[str, object]]:
        nonlocal remaining
        items = parent.get(field, [])
        if not isinstance(items, list):
            raise ValueError(f"OSV {field} must be a list")
        remaining -= len(items)
        if remaining < 0 or (field == "severity" and len(items) > _MAX_SEVERITIES):
            raise ValueError("OSV advisory exceeds the record limit")
        if not all(isinstance(item, dict) for item in items):
            raise ValueError(f"OSV {field} entries must be objects")
        return items

    records(raw, "severity")
    for affected in records(raw, "affected"):
        records(affected, "severity")
        for interval in records(affected, "ranges"):
            records(interval, "events")


def _named_key(ecosystem: str, name: str) -> tuple[str, str]:
    if ecosystem == "PyPI":
        name = re.sub(r"[-_.]+", "-", name.lower())
    elif ecosystem == "NuGet":
        name = name.lower()
    return ecosystem, name


def _package_keys(purl: PackageURL) -> Iterator[_PackageKey]:
    """Prefer PURLs; fall back only where the OSV name identifies the entire package."""
    yield purl.to_string()
    yield purl._replace(version=None).to_string()
    ecosystem = _ECOSYSTEMS.get(purl.type)
    if ecosystem is None or purl.qualifiers or purl.subpath:
        return
    name = purl.name
    if purl.namespace:
        if ecosystem == "Maven":
            name = f"{purl.namespace}:{name}"
        elif ecosystem in {"npm", "Go"}:
            name = f"{purl.namespace}/{name}"
        else:
            return
    elif ecosystem == "Maven":
        return
    yield _named_key(ecosystem, name)


class _Severity(BaseModel):
    type: _Value
    score: _Value


class _Package(BaseModel):
    purl: str | None = None
    ecosystem: str | None = None
    name: str | None = None

    def key(self) -> _PackageKey | None:
        if self.purl is not None:
            return PackageURL.from_string(self.purl).to_string()
        if self.ecosystem and self.name:
            return _named_key(self.ecosystem, self.name)
        return None


class _Event(BaseModel):
    fixed: _Value | None = None


class _Range(BaseModel):
    type: str
    events: list[_Event] = Field(fail_fast=True)


class _Affected(BaseModel):
    package: _Package | None = None
    severity: list[_Severity] = Field(default_factory=list, fail_fast=True)
    ranges: list[_Range] = Field(default_factory=list, fail_fast=True)


class _Advisory(BaseModel):
    aliases: list[_Value] | None = Field(default=None, max_length=256, fail_fast=True)
    severity: list[_Severity] = Field(default_factory=list, fail_fast=True)
    database_specific: dict[str, object] = Field(default_factory=dict)
    affected: list[_Affected] = Field(default_factory=list, fail_fast=True)


class AdvisoryDetails:
    """Index evidence once per advisory, never across unrelated packages."""

    def __init__(self, raw: dict[str, object]) -> None:
        _check_advisory_size(raw)
        advisory = _Advisory.model_validate(raw)
        self.aliases = None if advisory.aliases is None else tuple(sorted(set(advisory.aliases)))
        scores = {f"{item.type}: {item.score}" for item in advisory.severity}
        rating = advisory.database_specific.get("severity")
        if isinstance(rating, str) and rating.strip():
            scores.add(rating)
        self.severity = tuple(sorted(scores)) or None
        fixes: dict[_PackageKey, set[str]] = defaultdict(set)
        ratings: dict[_PackageKey, set[str]] = defaultdict(set)
        for affected in advisory.affected:
            if not affected.package or (key := affected.package.key()) is None:
                continue
            for item in affected.severity:
                ratings[key].add(f"{item.type}: {item.score}")
            for interval in affected.ranges:
                # GIT events identify commits, not fixed package versions.
                if interval.type in {"SEMVER", "ECOSYSTEM"}:
                    fixes[key].update(event.fixed for event in interval.events if event.fixed)
        self._fixes = {key: tuple(sorted(values)) for key, values in fixes.items() if values}
        self._ratings = {key: tuple(sorted(values)) for key, values in ratings.items()}

    def for_package(
        self, purl: PackageURL
    ) -> tuple[tuple[str, ...] | None, tuple[str, ...] | None]:
        ratings: tuple[str, ...] | None = None
        fixes: tuple[str, ...] | None = None
        for key in _package_keys(purl):
            ratings = ratings or self._ratings.get(key)
            fixes = fixes or self._fixes.get(key)
        return ratings or self.severity, fixes


def scan_osv(
    source: OsvSource, components: tuple[ComponentIdentity, ...]
) -> Iterator[tuple[VulnerabilityFinding, AdvisoryDetails]]:
    """Keep only one advisory in memory while expanding its matches."""
    for advisory, findings in source.scan_advisories(components):
        try:
            details = AdvisoryDetails(advisory.raw)
        except ValueError as exc:
            raise OsvResponseError("invalid OSV advisory details") from exc
        for finding in findings:
            yield finding, details
