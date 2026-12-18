"""Match an SBOM against a finding source without generating VEX."""

from __future__ import annotations

from collections.abc import Iterator, Mapping
from functools import partial
from pathlib import Path

from packageurl import PackageURL
from pydantic import ValidationError

from vexcalibur.domain import (
    ComponentIdentity,
    VexRemediationCategory,
    VulnerabilityFinding,
    canonical_component_version,
    validate_source_before_inventory_load,
)
from vexcalibur.github_sbom import (
    DEFAULT_GITHUB_API_URL,
    GithubSbomClient,
    normalize_github_api_url,
    parse_github_repository,
    resolve_github_token,
)
from vexcalibur.sbom import SbomError
from vexcalibur.sbom_selection import load_inventory
from vexcalibur.scan_result import (
    SCAN_RESULT_SCHEMA_VERSION,
    ScanMatch,
    ScanOutputError,
    ScanResult,
    SkippedComponent,
    bounded_matches,
    validate_skipped_refs,
)
from vexcalibur.source_options import GenerateSourceOptionError, resolve_generate_source_options
from vexcalibur.sources.local import LocalFindingsError, LocalFindingsSource
from vexcalibur.sources.osv import OsvConfigurationError, OsvSource
from vexcalibur.sources.osv_details import AdvisoryDetails, scan_osv


class NoUsablePackagesError(SbomError):
    """The inventory has no versioned packages to scan."""

    def __init__(self, skipped_count: int) -> None:
        super().__init__(f"no usable versioned packages ({skipped_count} skipped)")


def scan_sbom(
    *,
    input_file: Path,
    offline: bool = False,
    findings_file: Path | None = None,
    osv_base_url: str | None = None,
    allow_public_osv: bool = False,
    osv_source_name: str | None = None,
    osv_source_url: str | None = None,
    osv_headers: Mapping[str, str] | None = None,
) -> ScanResult:
    """Scan a local CycloneDX or SPDX file.

    Pass findings_file to stay offline, osv_base_url to use a mirror, or
    allow_public_osv=True to send the package inventory to public OSV.
    Check result.complete even when there are no matches.

    Raises:
        SbomError: The inventory is invalid or has no versioned packages.
        VulnerabilitySourceError: The source configuration or lookup failed.
        ScanOutputError: The result exceeds a scan limit or has conflicting data.
    """
    source = _source(
        offline=offline,
        findings_file=findings_file,
        osv_base_url=osv_base_url,
        allow_public_osv=allow_public_osv,
        osv_source_name=osv_source_name,
        osv_source_url=osv_source_url,
        osv_headers=osv_headers,
    )
    skipped: list[SkippedComponent] = []
    try:
        components = load_inventory(input_file, missing_purl=partial(_missing_purl, skipped))
    except SbomError:
        raise SbomError("invalid or unreadable SBOM") from None
    return _scan(components, skipped, source)


def scan_github_sbom(
    *,
    repository: str,
    github_api_url: str = DEFAULT_GITHUB_API_URL,
    github_token_env: str | None = None,
    use_gh_auth: bool = True,
    findings_file: Path | None = None,
    osv_base_url: str | None = None,
    allow_public_osv: bool = False,
    osv_source_name: str | None = None,
    osv_source_url: str | None = None,
    osv_headers: Mapping[str, str] | None = None,
) -> ScanResult:
    """Scan the GitHub Dependency Graph SBOM for OWNER/REPO.

    The same source options and exceptions apply as for scan_sbom. Fetching
    the inventory requires network access even with local findings. It doesn't
    authorize public OSV queries. GitHub failures raise GithubSbomError.
    """
    source = _source(
        findings_file=findings_file,
        osv_base_url=osv_base_url,
        allow_public_osv=allow_public_osv,
        osv_source_name=osv_source_name,
        osv_source_url=osv_source_url,
        osv_headers=osv_headers,
    )
    skipped: list[SkippedComponent] = []
    repo = parse_github_repository(repository)
    url = normalize_github_api_url(github_api_url)
    token = resolve_github_token(api_url=url, token_env=github_token_env, allow_gh_cli=use_gh_auth)
    components = GithubSbomClient(api_url=url, token=token).component_identities(
        repo.full_name, missing_purl=partial(_missing_purl, skipped)
    )
    return _scan(components, skipped, source)


def _source(
    *,
    offline: bool = False,
    findings_file: Path | None = None,
    osv_base_url: str | None = None,
    allow_public_osv: bool = False,
    osv_source_name: str | None = None,
    osv_source_url: str | None = None,
    osv_headers: Mapping[str, str] | None = None,
) -> LocalFindingsSource | OsvSource:
    if allow_public_osv is not True and allow_public_osv is not False:
        raise OsvConfigurationError("allow_public_osv must be a boolean")
    try:
        options = resolve_generate_source_options(
            findings_file=findings_file,
            offline=offline,
            osv_url=osv_base_url,
            allow_public_osv=allow_public_osv,
            osv_source_name=osv_source_name,
            osv_source_url=osv_source_url,
        )
        source = options.source(headers=osv_headers)
    except GenerateSourceOptionError as exc:
        raise OsvConfigurationError(str(exc)) from None
    validate_source_before_inventory_load(source)
    return source


def _missing_purl(skipped: list[SkippedComponent], ref: object, name: object) -> None:
    try:
        skipped.append(
            SkippedComponent(
                component_ref=ref if isinstance(ref, str) and ref else None,
                name=name if isinstance(name, str) and name else None,
                purl=None,
                reason="missing_purl",
            )
        )
    except ValidationError:
        raise SbomError("invalid skipped component") from None


def _scan(
    components: tuple[ComponentIdentity, ...],
    skipped: list[SkippedComponent],
    source: LocalFindingsSource | OsvSource,
) -> ScanResult:
    try:
        validate_skipped_refs(skipped, (component.ref for component in components))
    except ValueError:
        raise SbomError("duplicate component reference in inventory") from None
    installed: dict[str, PackageURL] = {}
    for component in components:
        version = canonical_component_version(version=component.version, purl=component.purl)
        if not version or not version.strip():
            try:
                skipped.append(
                    SkippedComponent(
                        component_ref=component.ref,
                        name=component.name,
                        purl=component.purl.to_string(),
                        reason="missing_version",
                    )
                )
            except ValidationError:
                raise SbomError("invalid unversioned component") from None
            continue
        installed[component.ref] = component.purl._replace(version=version)
    if not installed:
        raise NoUsablePackagesError(len(skipped))

    matches: dict[tuple[str, str, str, str, str], ScanMatch] = {}
    for match in bounded_matches(_matches(source, components, installed)):
        key = (match.purl, match.id, match.component_ref, match.source_name, match.source_url)
        if matches.setdefault(key, match) != match:
            raise ScanOutputError("conflicting matches for one component and advisory")
    skipped.sort(key=lambda s: (s.reason, s.component_ref or "", s.name or "", s.purl or ""))
    result = ScanResult(
        schema_version=SCAN_RESULT_SCHEMA_VERSION,
        complete=not skipped,
        scanned_count=len(installed),
        skipped=tuple(skipped),
        matches=tuple(matches[key] for key in sorted(matches)),
    )
    result.to_json()
    return result


def _matches(
    source: LocalFindingsSource | OsvSource,
    components: tuple[ComponentIdentity, ...],
    installed: dict[str, PackageURL],
) -> Iterator[ScanMatch]:
    names = {component.ref: component.name for component in components}
    findings: Iterator[tuple[VulnerabilityFinding, AdvisoryDetails | None]]
    if isinstance(source, OsvSource):
        findings = scan_osv(source, tuple(c for c in components if c.ref in installed))
    else:
        # Resolve selectors against the whole inventory, including skipped versions.
        try:
            resolved = source.findings_for_components(components)
        except LocalFindingsError:
            raise LocalFindingsError("invalid local findings or component selectors") from None
        findings = ((finding, None) for finding in resolved if finding.component_ref in installed)
    for finding, details in findings:
        ref = finding.component_ref
        try:
            yield _match(finding, names[ref], installed[ref], details)
        except ValueError:
            raise ScanOutputError("invalid match identity or advisory details") from None


def _match(
    finding: VulnerabilityFinding,
    name: str,
    package: PackageURL,
    details: AdvisoryDetails | None,
) -> ScanMatch:
    fixes: tuple[str, ...] | None = None
    severity = None
    aliases = None
    if details is not None:
        aliases = details.aliases
        severity, fixes = details.for_package(package)
    elif finding.remediation_category in (
        VexRemediationCategory.NO_FIX_PLANNED,
        VexRemediationCategory.NONE_AVAILABLE,
    ):
        if finding.fixed_version is not None:
            raise ValueError("conflicting fix evidence")
        fixes = ()
    elif finding.fixed_version is not None:
        fixes = (finding.fixed_version,)
    return ScanMatch(
        component_ref=finding.component_ref,
        name=name,
        purl=package.to_string(),
        version=package.version or "",
        id=finding.id,
        source_name=finding.source_name,
        source_url=finding.source_url,
        aliases=aliases,
        severity=severity,
        fixed_versions=fixes,
    )
