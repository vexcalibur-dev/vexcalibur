# Local findings format

A local findings file supplies vulnerability and exploitability data without a network provider. The file must resolve to a regular file and contain no more than 5 MiB of UTF-8 JSON. A symbolic link to a regular file is accepted. FIFOs, devices, sockets, directories, and links to those objects are rejected before content is read.

The top-level value is an object with one required `findings` array. Unknown fields and duplicate object keys at any depth are rejected. JSON may contain at most 100 nested arrays or objects, and an integer literal may contain at most 1,000 decimal digits. The array may contain at most 10,000 items.

```json
{
  "findings": [
    {
      "id": "CVE-2026-0001",
      "component_ref": "component:django",
      "source_name": "Internal Review",
      "source_url": "https://security.example.test/vulns/CVE-2026-0001",
      "modified": "2026-01-01T00:00:00Z",
      "analysis_state": "not_affected",
      "justification": "vulnerable_code_not_in_execute_path",
      "analysis_detail": "No request handler calls the affected parser.",
      "impact_statement": "Requests cannot reach the vulnerable code."
    }
  ]
}
```

## Top-level field

| Field | Required | Type | Description |
| --- | --- | --- | --- |
| `findings` | Yes | Array | Zero to 10,000 finding objects. CycloneDX accepts an empty array, but OpenVEX, CSAF, and SPDX 3 output reject it. |

## Finding fields

| Field | Required | Default | Rules |
| --- | --- | --- | --- |
| `id` | Yes | — | Non-empty vulnerability identifier. |
| `component_ref` | One selector required | — | Non-empty component reference from the parsed SBOM. |
| `purl` | One selector required | — | Valid package URL that matches exactly one parsed component. |
| `source_name` | No | `Local` | Non-empty string. |
| `source_url` | No | `https://vexcalibur.dev/sources/local` | HTTP or HTTPS URL with a host and no username or password. CSAF output also requires ASCII RFC 3986 syntax. |
| `description` | No | Omitted | Nonblank text describing the vulnerability. OpenVEX writes it to `vulnerability.description`. |
| `modified` | No | Omitted | ISO-8601 timestamp string. Naive values are treated as UTC. |
| `analysis_state` | No | `in_triage` | One of the states listed below. |
| `analysis_detail` | No | `Provided by local findings file; manual exploitability analysis required.` | Non-empty human-readable analysis. |
| `action_statement` | No | Omitted | Non-empty remediation or mitigation text. OpenVEX, CSAF, and SPDX 3 require it for `exploitable` and reject it for other states. |
| `impact_statement` | No | Omitted | Non-empty impact text. OpenVEX, CSAF, and SPDX 3 require it for `false_positive`, accept it for `not_affected`, and reject it for other states. |
| `justification` | No | Omitted | One of the [justifications](justifications) below. Only valid for `not_affected`. |
| `fixed_version` | No | Omitted | Non-empty version text. OpenVEX, CSAF, and SPDX 3 require it for `resolved` and reject it for other states. It must match the emitted product package URL version. |
| `remediation_category` | No | Omitted | One of the remediation categories listed below. CSAF requires it for `exploitable`; SPDX 3 accepts it only there. Both reject it for other states. |

Supported `analysis_state` values are `resolved`, `exploitable`, `in_triage`, `false_positive`, and `not_affected`.

Supported `remediation_category` values are `mitigation`, `no_fix_planned`, `none_available`, `vendor_fix`, and `workaround`.

Do not put credentials or secrets in `source_url`, including its query string. Vexcalibur rejects URL userinfo such as `user:password@host`. Query values may be serialized into every generated VEX format, so use an attributable public advisory URL rather than a signed or credential-bearing link.

CycloneDX output ignores `action_statement`, `impact_statement`, `fixed_version`, and `remediation_category`. These fields do not change CycloneDX grouping, content, or document identity.

For OpenVEX, use an advisory URL for `source_url` or omit the field.
The default URL identifies the local source, not a vulnerability. See
[Vulnerability identity](vulnerability-identity) for when
the URL becomes `vulnerability.@id`. Use `description` for the flaw and
`analysis_detail` for your assessment of this product.

OpenVEX ignores `remediation_category`. It does not change OpenVEX grouping,
content, or document identity. CSAF emits the category with a product-scoped
remediation and will not infer one from `action_statement` or
`analysis_detail`.

OpenVEX and SPDX 3 reject nonidentical assertions for the same vulnerability
ID and emitted product package URL. Differences in source, state, analysis
detail, action statement, impact statement, justification, fixed version, or modification
time make assertions nonidentical for both. OpenVEX also distinguishes
vulnerability descriptions. SPDX 3 also distinguishes
remediation categories. CSAF groups provenance and evidence when the
effective product status agrees, including multiple action or impact objects,
but rejects contradictory effective statuses for the pair.

`modified` describes the source record. CycloneDX maps it to vulnerability
`updated`; OpenVEX keeps it in `status_notes`. CSAF keeps it in vulnerability
notes. SPDX 3 keeps it in status notes and emits a vulnerability
`modifiedTime` only when the findings for that vulnerability report exactly
one distinct time. No output treats it as a document or statement revision
time.

OpenVEX, CSAF, and SPDX 3 require a version in the emitted product package
URL. They use the component's separate version when the package URL is
unversioned and reject the assertion when both are unversioned.

CSAF maps `false_positive` and `not_affected` to the same
`known_not_affected` product status. It preserves the original state in notes
so consumers can see the lossy mapping. Read the [CSAF output
contract](csaf-output.md) for all state and evidence mappings.

(justifications)=
## Justifications

For `not_affected`, OpenVEX, CSAF, and SPDX 3 require `justification`,
`impact_statement`, or both. CycloneDX requires neither. A reason written
in `analysis_detail` stays prose, even if it matches a value below.

All formats reject unknown reasons and reasons on any other state,
including `false_positive`. Set `analysis_state` explicitly because it
defaults to `in_triage`.

| `justification` | CycloneDX 1.6 `analysis.justification` |
| --- | --- |
| `component_not_present` | No mapping |
| `vulnerable_code_not_present` | `code_not_present` |
| `vulnerable_code_not_in_execute_path` | `code_not_reachable` |
| `vulnerable_code_cannot_be_controlled_by_adversary` | No mapping |
| `inline_mitigations_already_exist` | No mapping |

When there is no mapping, Vexcalibur logs a warning, omits
`analysis.justification`, and appends a line to `analysis.detail`.
For example, the line for the first value is `Justification: component_not_present`.

## Component matching

At least one of `component_ref` and `purl` is required.

For local CycloneDX input, `component_ref` is the component's `bom-ref`. For GitHub SPDX input, it is the package `SPDXID` when present and otherwise the package URL.

For local SPDX 3 input, `component_ref` is the package's nonblank `spdxId`
with outer whitespace removed. A missing or blank `spdxId` falls back to the
canonical package URL.

When both selectors appear, they must identify the same component. A package URL that appears under more than one component reference is ambiguous and rejected; use `component_ref` in that case.
