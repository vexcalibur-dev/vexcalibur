"""Package-scoped advisory metadata for OSV scans."""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterator
from typing import Annotated

from packageurl import PackageURL
from pydantic import BaseModel, Field

from vexcalibur.domain import ComponentIdentity, VulnerabilityFinding
from vexcalibur.sources.osv import OsvResponseError, OsvSource

_Value = Annotated[str, Field(min_length=1, max_length=1024)]


class _Severity(BaseModel):
    type: _Value
    score: _Value


class _Package(BaseModel):
    purl: str | None = None


class _Event(BaseModel):
    fixed: _Value | None = None


class _Range(BaseModel):
    type: str
    events: list[_Event] = Field(max_length=10_000, fail_fast=True)


class _Affected(BaseModel):
    package: _Package | None = None
    severity: list[_Severity] = Field(default_factory=list, max_length=256, fail_fast=True)
    ranges: list[_Range] = Field(default_factory=list, max_length=10_000, fail_fast=True)


class _Advisory(BaseModel):
    aliases: list[_Value] | None = Field(default=None, max_length=256)
    severity: list[_Severity] = Field(default_factory=list, max_length=256, fail_fast=True)
    database_specific: dict[str, object] = Field(default_factory=dict)
    affected: list[_Affected] = Field(default_factory=list, max_length=10_000, fail_fast=True)


class AdvisoryDetails:
    """Index evidence once per advisory, never across unrelated packages."""

    def __init__(self, raw: dict[str, object]) -> None:
        advisory = _Advisory.model_validate(raw)
        self.aliases = None if advisory.aliases is None else tuple(sorted(set(advisory.aliases)))
        scores = {f"{item.type}: {item.score}" for item in advisory.severity}
        rating = advisory.database_specific.get("severity")
        if isinstance(rating, str) and rating.strip():
            scores.add(rating)
        self.severity = tuple(sorted(scores)) or None
        fixes: dict[str, set[str]] = defaultdict(set)
        ratings: dict[str, set[str]] = defaultdict(set)
        for affected in advisory.affected:
            if not affected.package or not affected.package.purl:
                continue
            key = PackageURL.from_string(affected.package.purl).to_string()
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
        exact = purl.to_string()
        package = purl._replace(version=None).to_string()
        return (
            self._ratings.get(exact) or self._ratings.get(package) or self.severity,
            self._fixes.get(exact) or self._fixes.get(package),
        )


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
