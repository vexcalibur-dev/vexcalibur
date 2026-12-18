# Generate OpenVEX

Use `vexcalibur generate --format openvex` to write OpenVEX 0.2.0 JSON. CycloneDX remains the default when `--format` is absent.

OpenVEX requires a document author and at least one statement. Some statuses also require explicit evidence fields.

## Prerequisites

Before you begin:

- Install Vexcalibur `v0.2.0` or newer. See [Install Vexcalibur](../install.md).
- Have a CycloneDX SBOM, [SPDX 2.3 JSON](use-spdx2-sbom-input.md), or
  [supported SPDX 3 input](use-spdx3-sbom-input.md)
  and a reviewed findings file ready. The example calls
  them `sbom.json` and `findings.json`.
- Open a Bash-compatible shell.
- Confirm that `/tmp` is writable, or replace the example output path.

The minimum version above covers the output format. For SPDX input, also
check that `vexcalibur generate --help` lists your input format: SPDX 2.3 JSON
or SPDX 3 JSON-LD. If it doesn't, install a newer release.

This example needs no service credentials and contacts no network service.

## Generate from local inputs

Confirm that your release supports OpenVEX:

```bash
vexcalibur generate --help
```

The `--format` choices must include `openvex`. If they don't, install a newer
release.

The command below reads only local files. It does not contact GitHub or an OSV service.

<!-- openvex-local-example:start -->
```bash
vexcalibur generate \
  sbom.json \
  --offline \
  --findings-file findings.json \
  --format openvex \
  --author "Example Security Team" \
  --author-role "VEX document producer" \
  --timestamp 2026-06-23T00:00:00Z \
  --output /tmp/vexcalibur-openvex.json
```
<!-- openvex-local-example:end -->

The command should exit with status `0` and print nothing. It writes grouped
statements to `/tmp/vexcalibur-openvex.json`.

Findings that agree on the vulnerability, source, state, and evidence become a
single statement listing every affected product, so the statement count can be
lower than the finding count. The [OpenVEX output
reference](../reference/openvex-output.md) lists the exact grouping values.

## Check the result

Confirm the context, the author claim, and that the document carries
statements:

```bash
python - <<'PY'
import json
from pathlib import Path

document = json.loads(Path("/tmp/vexcalibur-openvex.json").read_text())

assert document["@context"] == "https://openvex.dev/ns/v0.2.0"
assert document["author"] == "Example Security Team"
statements = document["statements"]
assert statements
print(f"OpenVEX 0.2.0 document with {len(statements)} statements")
PY
```

This is a field check, not validation against the full OpenVEX schema. The
repository test suite validates generated documents against the pinned
official 0.2.0 schema on every change; see the [OpenVEX output
reference](../reference/openvex-output.md) for the exact pin.

To run that schema validation yourself, install from source and use the
committed schema at `tests/fixtures/schemas/openvex-0.2.0.schema.json` with the
checkout's `jsonschema` dependency.

(revise-a-document)=
## Revise a document

Check that `vexcalibur generate --help` lists `--previous` and `--document-id`.
To publish at a fixed IRI, add `--document-id https://security.example.org/vex/widget`
to the generation command when you first issue the document. You can also revise the
file above with its generated ID.

Keep the last published file. Update `findings.json` with the complete set of
findings you want to publish, then write the candidate to a separate file:

```bash
vexcalibur generate \
  sbom.json \
  --offline \
  --findings-file findings.json \
  --format openvex \
  --author "Example Security Team" \
  --author-role "VEX document producer" \
  --previous /tmp/vexcalibur-openvex.json \
  --timestamp 2026-06-24T00:00:00Z \
  --output /tmp/vexcalibur-openvex-next.json
```

Compare the two files before publishing. Both should have the same `@id`
and original `timestamp`. If you changed a statement, expect `version` 2
and a `last_updated` time of `2026-06-24T00:00:00Z`. If you left the findings
unchanged, expect version 1. Keep the author and role the same for this
check because [metadata changes](document-revisions)
can also advance the version.

For the next revision, pass the file you actually published to `--previous`.
Repeating `--document-id` alone starts again at version 1.

## Supply affected actions

Set `action_statement` when a local finding uses `analysis_state: exploitable`:

```json
{
  "id": "CVE-2026-0002",
  "source_url": "https://security.example.org/advisories/CVE-2026-0002",
  "description": "The parser accepts unsafe property names.",
  "component_ref": "pkg:npm/minimist@0.0.8",
  "analysis_state": "exploitable",
  "analysis_detail": "The affected feature is reachable.",
  "action_statement": "Upgrade minimist to version 1.2.8 or later."
}
```

Vexcalibur maps `exploitable` to OpenVEX `affected`. It refuses to use `analysis_detail` as the action because reachability analysis is not remediation guidance.

## Supply status evidence

OpenVEX rendering applies these field rules:

| Analysis state | OpenVEX status | Required field | Rule |
| --- | --- | --- | --- |
| `resolved` | `fixed` | `fixed_version` | Must equal the version in the emitted product package URL. |
| `exploitable` | `affected` | `action_statement` | Must describe remediation or mitigation. |
| `in_triage` | `under_investigation` | None | Do not supply an OpenVEX-only evidence field. |
| `false_positive` | `not_affected` | `impact_statement` | Must explain why the product is not affected. |
| `not_affected` | `not_affected` | `justification`, `impact_statement`, or both | Choose a reason that matches your findings, or describe the impact. |

Each evidence field is valid only for the states shown in the table. Vexcalibur does not substitute `analysis_detail` for one of these fields.

For a resolved finding on `pkg:pypi/django@1.2`, use the exact product version:

```json
{
  "id": "CVE-2026-0001",
  "component_ref": "component:django",
  "analysis_state": "resolved",
  "analysis_detail": "The installed release contains the fix.",
  "fixed_version": "1.2"
}
```

For `not_affected`, choose a [justification](justifications) that matches
your review. If none fits, supply an `impact_statement` instead. You can
also include both:

```json
{
  "id": "CVE-2026-0005",
  "component_ref": "component:django",
  "analysis_state": "not_affected",
  "justification": "vulnerable_code_not_in_execute_path",
  "impact_statement": "No request handler calls the affected parser."
}
```

## Change the inventory or finding source

OpenVEX uses the same inventory and finding sources as CycloneDX output. Keep the format and author options, then choose one source mode:

| Task | Replace the local source options with |
| --- | --- |
| Query a private OSV-compatible service | `--osv-url https://osv.internal.example` |
| Query public OSV with approved inventory | `--allow-public-osv` |
| Fetch a GitHub SBOM | Replace the input path with `--github-repo OWNER/REPO`; keep a finding-source option |

OSV findings enter the domain as `in_triage`. They become OpenVEX `under_investigation` statements.

> **Warning:** `--allow-public-osv` sends package URLs and versions to `https://api.osv.dev`. The OpenVEX author options do not change this data-sharing boundary.

See the [CycloneDX generation guide](generate-cyclonedx-vex.md) for private mirror and GitHub authentication examples. The source flags behave the same for both output formats.

## Resolve common failures

`--author is required with --format openvex` means the command cannot identify who makes the statements. Pass an individual or organization that accepts responsibility for the document.

`OpenVEX output requires at least one vulnerability finding` means the selected source returned no findings. OpenVEX has no standalone empty-document form, so Vexcalibur does not invent a placeholder statement.

`requires an action_statement` means an `exploitable` local finding lacks remediation or mitigation text. Add that field or correct the analysis state.

If the error says `require an impact_statement`, check `analysis_state`.
For `false_positive`, add an `impact_statement`. For `not_affected`, add
an `impact_statement` or a valid `justification`.

`requires fixed_version` means a `resolved` finding does not confirm the fixed product version. Set it to the exact version in the emitted product package URL.

`fixed_version ... does not match product` means the declared fixed version differs from the emitted product. Correct the inventory or the finding instead of weakening the assertion.

`must include a version` means the matched component has no version in its package URL or inventory field. Add a precise component version before making an OpenVEX assertion.

`overlapping assertions` means the input makes different claims about one vulnerability and product. Keep one assertion for that pair. Differences in source, description, state, detail, evidence, or modification time make assertions distinct.

Read the [OpenVEX output reference](../reference/openvex-output.md) before publishing or converting the result.
