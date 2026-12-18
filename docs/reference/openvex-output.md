# OpenVEX output

`vexcalibur generate --format openvex` writes OpenVEX 0.2.0 JSON. Vexcalibur implements the renderer without an OpenVEX runtime library.

Vexcalibur targets the [OpenVEX 0.2.0 specification](https://github.com/openvex/spec/blob/7667061835da09300f913e26be10ee03c05e784d/OPENVEX-SPEC.md). Tests use the [official schema at commit `a68ccd1`](https://github.com/openvex/spec/blob/a68ccd19b15a9604d28ef66ebf33f27a772ba4ec/openvex_json_schema.json). The release tag predates that schema file, so the repository vendors and pins the later schema.

## Document contract

| Field | Value |
| --- | --- |
| `@context` | `https://openvex.dev/ns/v0.2.0` |
| `@id` | Previous document ID, explicit `--document-id`, or a content-derived `urn:uuid:` |
| `author` | Required `--author` value, trimmed at both ends |
| `role` | Optional `--author-role` value |
| `timestamp` | Original issue time. For a new document, `--timestamp` in UTC or the current UTC time. |
| `last_updated` | Time of the most recent revision, omitted on first issue |
| `version` | Starts at `1` and advances by one per revision |
| `tooling` | `Vexcalibur` |
| `statements` | One or more grouped findings |

JSON keys are sorted. Indentation is two spaces, and the file ends with a newline.

Without either identity option, Vexcalibur computes a UUIDv5 over the canonical
document before adding `@id`. Even a new timestamp changes that ID.
`--document-id` sets the ID. It doesn't fetch the document or recover its version.

Document IDs and vulnerability URLs must be absolute IRIs without user
information. This applies to previous documents too. The pinned schema
checker accepts Unicode characters only in the Basic Multilingual Plane
(U+0000 through U+FFFF). Private-use characters (U+E000 through U+F8FF)
are valid only in the query, not in a host, path, or fragment.

(document-revisions)=
## Document revisions

`--previous` keeps the previous `@id` and issue `timestamp`. Supply the full
current assessment, including the author and any role. If you also pass
`--document-id`, it must match the previous `@id` exactly. Vexcalibur compares
the two documents; it doesn't merge their findings.

| Change | Result |
| --- | --- |
| Only the requested time, JSON formatting, statement order, product order, or grouping differs | Keep the previous version and `last_updated`, including its absence. |
| Add, remove, or change a product's assertion, or change the author, role, or tooling | Increment the version and set `last_updated` to `--timestamp` or the current UTC time. |

Each comparison includes the full statement for a product. Changing a
description or a source date in `status_notes` counts even if the status
stays the same. A revision cannot predate the previous `last_updated` or,
if absent, the issue time.

Use a previous [standalone document](revise-a-document)
in the format described here. Vexcalibur accepts older vulnerabilities with
only a `name`. Adding an advisory `@id` on regeneration counts as a revision.

Not every schema-valid OpenVEX document qualifies. The reader requires the
versioned context above, timestamps with a time zone, and an integer version
from 1 through 9223372036854775807. The maximum cannot advance. Each product
must have the same versioned package URL in `@id` and `identifiers.purl`.
The reader rejects repeated vulnerability name and product pairs, unknown
fields, and structures such as subcomponents or statement timestamps.

## State mapping

Vexcalibur findings use a provider-neutral state model based on CycloneDX. OpenVEX has four statuses. Explicit evidence fields prevent the renderer from guessing across the semantic differences.

| Vexcalibur state | OpenVEX status | Additional field | Fidelity |
| --- | --- | --- | --- |
| `resolved` | `fixed` | Explicit `fixed_version` | The field must match the emitted product package URL version. This confirms that the identified product contains a fix. |
| `exploitable` | `affected` | Explicit `action_statement` | The OpenVEX status is broader. The original state remains in `status_notes`. |
| `in_triage` | `under_investigation` | None | Direct. |
| `false_positive` | `not_affected` | Explicit `impact_statement` | Lossy. OpenVEX has no false-positive status. The original state remains in `status_notes`. |
| `not_affected` | `not_affected` | `justification`, `impact_statement`, or both | Direct status mapping. |

Vexcalibur copies the [justification](justifications) to
the statement's `justification` field unchanged. If you supply both fields,
the statement includes both. A reason in `analysis_detail` appears only in
`status_notes`.

Each explicit evidence field is valid only for its listed states. Vexcalibur does not turn `analysis_detail` into an action or impact statement.

## Statement grouping

One statement represents findings that share these values:

- vulnerability ID.
- vulnerability description.
- source name and URL.
- original analysis state.
- analysis detail.
- action statement.
- impact statement.
- justification.
- fixed version.
- source modification time.

The statement contains sorted, unique products from the group. A difference in a grouping value can create another statement when the product sets do not overlap.

One vulnerability and emitted product may have only one effective assertion. Vexcalibur rejects nonidentical assertions for the same vulnerability ID and product package URL. Identical duplicate findings collapse into one assertion.

(vulnerability-identity)=
## Vulnerability identity

`vulnerability.name` contains the finding ID. The optional
`vulnerability.description` describes the flaw, not its impact on a product.
Changing the description changes the content-derived document ID on a fresh
run. With `--previous`, it changes the version instead.

Vexcalibur keeps `source_url` in `status_notes` and also copies it to
`vulnerability.@id` unless one of these conditions applies:

- The source marks the URL as shared. This includes the default local
  source URL and OSV provider URLs, including provenance aliases.
- The URL points to a site root with no query or fragment.
- More than one vulnerability ID uses the URL in this document.

Vexcalibur ignores host case and trailing slashes on the path when it
checks for shared URLs, including the default local source URL. It keeps
the original spelling in `status_notes`.

The renderer doesn't visit the URL to verify what it identifies. A feed
path used for just one finding can look like an advisory, so supply a URL
specific to the flaw.
Two products can share that URL for the same vulnerability.

## Product identity

Each referenced SBOM component becomes an OpenVEX product. The product `@id` and `identifiers.purl` contain the canonical package URL.

When a component has an unversioned package URL and a separate version, Vexcalibur adds that version to the emitted product URL. This avoids applying a statement to every version of a package.

OpenVEX output rejects a component when both its package URL and separate version lack a version. An unversioned product can match every package version, which would make a component review too broad.

An SBOM `bom-ref` or SPDX identifier may not be an IRI. Vexcalibur uses it for internal matching but does not copy it into the OpenVEX product.

This model treats each matched component as a product. Vexcalibur does not yet model a root product with affected subcomponents.

## Provenance and timestamps

OpenVEX has no structured fields for Vexcalibur's source name, source URL, or original state. The renderer preserves them in `status_notes` with the analysis detail. A resolved statement also records its confirmed fixed version there.

The local `modified` field describes the source record's update time. It appears in `status_notes`, but not in OpenVEX `last_updated`. The latter describes a document or statement revision and would claim a different event.

## Validation rules

Rendering stops with `VexRenderError` when:

- the author or optional role is empty.
- the author, role, or finding text contains an unpaired Unicode surrogate.
- the finding list is empty.
- a finding references an unknown component.
- a finding package URL differs from its component.
- an emitted product package URL has no version.
- required finding text is empty.
- an `exploitable` finding lacks `action_statement`, or another state supplies it.
- a `not_affected` finding has neither `justification` nor `impact_statement`.
- a `false_positive` finding lacks `impact_statement`.
- another state supplies either field, or `false_positive` supplies `justification`.
- a `resolved` finding lacks `fixed_version`, or another state supplies it.
- `fixed_version` differs from the version in the emitted product package URL.
- the same vulnerability and product have nonidentical assertions.
- component references are duplicated.

The official schema requires at least one statement. Vexcalibur also requires every standalone statement to contain at least one product, which the current schema does not enforce.

Tests validate golden output with JSON Schema Draft 2020-12 and format checks. A separate gate parses the same golden with official `go-vex` 0.2.8, validates every statement, and exercises package URL matching.

## Specification agility

OpenVEX is still evolving. Vexcalibur pins the context, schema commit, and Go compatibility version instead of following mutable upstream branches.

The tagged 0.2.0 prose shows an unversioned context in places. The current official Go implementation emits the versioned context used here.

Future OpenVEX changes stay inside `OpenVexJsonRenderer`. The current source's
CSAF and SPDX 3 support uses the separate `Csaf20VexJsonRenderer` and
`Spdx3JsonRenderer` over the same atomic document boundary, without changing
source adapters or the default CycloneDX contract.
