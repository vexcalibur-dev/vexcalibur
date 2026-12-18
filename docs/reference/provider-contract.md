# Vulnerability-source provider contract

A provider turns normalized SBOM components into `VulnerabilityFinding` values. A built-in renderer adapts them into atomic assertions before it writes a format. Neither stage needs the provider's request or storage format.

The [compatibility policy](compatibility.md) explains which extension changes
can ship within 1.x. Pin an exact package version in the embedding application.

This reference covers both first-party sources maintained with Vexcalibur and
external sources owned by an embedding application. External source code stays
in the embedding's package and implements the same public protocol.

## Protocol

A source implements `vexcalibur.api.VulnerabilitySource`:

```python
from vexcalibur.api import (
    ComponentIdentity,
    VulnerabilityFinding,
)


class ExampleSource:
    def findings_for_components(
        self,
        components: tuple[ComponentIdentity, ...],
    ) -> tuple[VulnerabilityFinding, ...]:
        return ()
```

`findings_for_components` receives the complete normalized component tuple and
returns zero or more immutable findings.

See the tested [custom generation
example](../examples/generate_custom_execution_report.py) for a provider that
returns no findings and prints a custom execution report.

Custom providers cannot assign their own report category. The caller must pass
a complete `GenerationExecutionContext` with
`FindingSourceCategory.CUSTOM` before it requests a report. Vexcalibur records
`custom` without exposing the provider name or endpoint.

Vexcalibur reserves `local_file`, `public_osv`, and `custom_osv` for exact
built-in source implementations. An injected OSV client is an extension and
therefore records `custom`, regardless of the endpoint it contacts.

## Optional preflight protocol

A source that must validate policy before Vexcalibur loads remote inventory can
also implement `GenerationSourcePreflight`:

```python
from dataclasses import dataclass

from vexcalibur.api import (
    ComponentIdentity,
    GenerationSourcePreflight,
    VulnerabilityFinding,
    VulnerabilitySourceInputError,
)


@dataclass(frozen=True)
class ExampleSource(GenerationSourcePreflight):
    public_data_sharing_allowed: bool

    def validate_before_inventory_load(self) -> None:
        if not self.public_data_sharing_allowed:
            raise VulnerabilitySourceInputError(
                "public data sharing requires explicit consent"
            )

    def findings_for_components(
        self,
        components: tuple[ComponentIdentity, ...],
    ) -> tuple[VulnerabilityFinding, ...]:
        return ()
```

`vexcalibur.api.generate_vex_from_github_source_result` owns remote-inventory
generation for the supported Python API and the CLI. It calls the hook once,
before GitHub authentication. See the [Python API
reference](python-api.rst) for the complete ordered contract.

The built-in GitHub helpers use the same internal sequence. The hook must only
inspect local configuration. It must not open a file, create a network client,
or make a request.

Raise `VulnerabilitySourceInputError` when the source configuration is invalid
for remote-inventory generation. Vexcalibur reports that exception as an
`SbomError` and retains the original exception as its cause. Other exceptions
propagate unchanged. A source with no preflight work can omit the method.

`LocalFindingsSource` omits the hook. Its document can refer to component
references from the GitHub SBOM, so Vexcalibur reads and validates the file
after it loads that inventory. This path does not send the inventory to a
finding service.

## Component identity

| Field | Type | Meaning |
| --- | --- | --- |
| `ref` | `str` | CycloneDX `bom-ref`, SPDX 3 `spdxId`, local or GitHub SPDX 2 `SPDXID`, or a package URL fallback |
| `name` | `str` | Component name |
| `version` | `str \| None` | Component version when supplied |
| `purl` | `packageurl.PackageURL` | Parsed package URL |
| `type` | `str` | CycloneDX component type; defaults to `library` |

The effective component version comes from the PURL when the PURL is versioned. Otherwise it comes from `version`. When both fields supply a version, Vexcalibur compares the decoded PURL version with `version` and rejects the component unless they are equal. Percent encoding that decodes to the same version is not a conflict.

## Vulnerability finding

| Field | Type | Required or default | Meaning |
| --- | --- | --- | --- |
| `id` | `str` | Required | Vulnerability identifier. |
| `source_name` | `str` | Required | Provider or assessment source name. |
| `source_url` | `str` | Required | Provider or advisory URL with no username or password. CSAF requires an ASCII RFC 3986 HTTP(S) URI. |
| `source_url_is_shared` | `bool` | `False` | Set this keyword argument to `True` for a feed or provider URL so OpenVEX won't use it as a vulnerability identifier. |
| `description` | `str \| None` | `None` | Description of the vulnerability, independent of the product assessment. |
| `component_ref` | `str` | Required | Reference copied from an input `ComponentIdentity`. |
| `purl` | `str` | Required | Canonical serialized package URL for that component. This is a string, unlike `ComponentIdentity.purl`. |
| `modified` | `datetime \| None` | `None` | Source update time. |
| `analysis_state` | `VexAnalysisState` | `VexAnalysisState.IN_TRIAGE` | VEX disposition for the component and vulnerability. |
| `analysis_detail` | `str` | `Detected by vulnerability source; manual exploitability analysis required.` | Human-readable analysis basis. |
| `action_statement` | `str \| None` | `None` | Remediation or mitigation guidance. OpenVEX, CSAF, and SPDX 3 require it for `exploitable` findings. |
| `impact_statement` | `str \| None` | `None` | Deployment impact. OpenVEX, CSAF, and SPDX 3 require it for `false_positive` and for `not_affected` without a justification. |
| `justification` | `VexJustification \| None` | `None` | Machine-readable reason. Valid only for `VexAnalysisState.NOT_AFFECTED`. |
| `fixed_version` | `str \| None` | `None` | Confirmed fixed product version. OpenVEX, CSAF, and SPDX 3 require it for `resolved` findings. It must match the emitted product package URL version. |
| `remediation_category` | `VexRemediationCategory \| None` | `None` | Machine-readable remediation kind. CSAF requires it for `exploitable` findings; SPDX 3 accepts it only there; CycloneDX and OpenVEX ignore it. |

Import `VexJustification` from `vexcalibur.api`. Each member's value is a
[local finding justification](justifications). For example,
pass `analysis_state=VexAnalysisState.NOT_AFFECTED` and
`justification=VexJustification.VULNERABLE_CODE_NOT_PRESENT` to
`VulnerabilityFinding`. OpenVEX, CSAF, and SPDX 3 preserve both the reason
and any supplied impact statement. CycloneDX uses the reason alone.

`remediation_category` accepts `mitigation`, `no_fix_planned`, `none_available`, `vendor_fix`, or `workaround`.

`component_ref` must equal a reference in the input component tuple. The built-in adapter rejects an unknown reference, a duplicate component reference, or a finding package URL that differs from its component.

Do not place credentials, signed-download secrets, or access tokens in `source_url`. The shared adapter and document boundary reject URL userinfo without copying it into an error. Query values are format-visible and are not a secret-storage mechanism.

Low-level result mappers must require explicit provenance. They must not label
arbitrary compatible-format results as an official provider by default.

OpenVEX, CSAF, and SPDX 3 accept `action_statement` only for `exploitable`,
`impact_statement` only for `false_positive` or `not_affected`, and
`fixed_version` only for `resolved`. OpenVEX and SPDX 3
reject nonidentical assertions for one vulnerability and emitted product. CSAF
groups same-effective-status provenance and evidence, but rejects
contradictory effective statuses for that pair. CSAF requires
`remediation_category` on `exploitable` and rejects it on other states; SPDX 3
accepts it only on `exploitable`. CycloneDX ignores all four evidence fields.

The adapter retains `remediation_category`. CSAF serializes it as the category
of a product-scoped remediation. SPDX 3 records it in status notes, so it
participates in SPDX grouping and document identity. CycloneDX and OpenVEX do
not serialize it, so it does not change their grouping, content, or document
identity.

An OpenVEX, CSAF, or SPDX 3 product must have a version in its package URL or
component version field. Those renderers reject an assertion that would
identify every package version.

## Errors

Raise `VulnerabilitySourceInputError` when the component inventory cannot form valid provider queries or matches. The shared generation path reports this as an SBOM input error.

Raise a `VulnerabilitySourceError` subclass for configuration, network, response, parsing, or local-file failures. Keep a narrower provider exception when callers need to distinguish the failure.

Expected CLI failures should not expose Python tracebacks.

## Network boundary

A network source must make public data sharing explicit. At minimum, it should:

- identify its public endpoint.
- require consent before sending package URLs, versions, or an SBOM-derived inventory there.
- accept a private endpoint when the upstream API can be mirrored.
- document the data that leaves the runner.
- attribute returned data to the effective provider rather than a compatible
  wire protocol.
- disable or explicitly validate redirects so queries cannot cross the chosen
  trust boundary.
- bound encoded and decoded response bytes, pagination, overall time, parsed
  records, and the provider-to-component expansion.

The OSV source implements this policy with `--allow-public-osv` and `--osv-url`.
A custom source owns its network policy whether it is passed to
`generate_vex_from_source` or `generate_vex_from_github_source_result`.

An offline source should not create a network client. It should define limits for local data and reject ambiguous component matches.

## Implementation contract

First-party provider code belongs under `src/vexcalibur/sources`. An external
provider remains in the embedding's package; it does not need to modify or
install modules into the `vexcalibur` namespace.

1. Validate configuration before I/O.
2. Map `ComponentIdentity` values to provider queries or lookup keys.
3. Validate each response or local document.
4. Return `VulnerabilityFinding` values in stable order.
5. Leave assertion adaptation, grouping, and serialization to the selected renderer.

Do not duplicate output-format rules in a provider. For built-in formats, the document adapter owns shared identity checks. A renderer owns grouping, required evidence, and format-specific loss.

## Tests

Cover configuration, trust-boundary enforcement, parsing, invalid shapes,
mapping, and CLI error reporting. A paginated network source also needs
exact-limit and limit-plus-one body tests, compressed and chunked responses,
error-body limits, repeated and oversized tokens, pagination floods, record
deduplication, total deadlines, and expansion-limit tests.

When a provider implements `GenerationSourcePreflight`, add an ordering test
that makes the hook fail. Assert that Vexcalibur did not resolve GitHub
credentials, construct a GitHub client, or call the inventory loader. Add a
successful ordering test that proves the hook runs exactly once before those
operations.

First-party providers put these tests in the Vexcalibur suite. External
providers run the equivalent contract and integration tests in their owning
package.

Contributors changing a first-party provider should also run the repository
gates in [Reproduce important gates](../contributing/ci.md).

Run live tests only with data approved for the provider's public endpoint.
