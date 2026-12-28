# Command-line interface

The package installs two executables:

| Command | Purpose |
| --- | --- |
| `vexcalibur` | Primary interface |
| `vexy` | Compatibility interface for a limited set of legacy invocations |

Pin an exact release in automation. The [compatibility policy](compatibility.md)
defines the command, default, exit-status, and machine-readable output
guarantees for 1.x. Human-readable messages are not parsing contracts.

Run `vexcalibur --help` or `vexcalibur COMMAND --help` for help generated from the installed version. Expected input and source errors are printed without a Python traceback. Automation should treat every nonzero status as failure.

## `vexcalibur reconcile`

```text
vexcalibur reconcile SCAN_FILE --triage FILE [--as-of YYYY-MM-DD] [--format summary|json]
```

Compare a saved JSON scan with [triage decisions](triage.md) offline.
The review date defaults to today in UTC. Use `--as-of` for reproducible
comparisons. The default summary shows counts. JSON also includes the
decisions, evidence, and outcomes for each pair.

Exit status 0 means reconciliation completed with full scan coverage.
It does not mean the release is safe. Incomplete coverage produces a
report and exits 1. Invalid input files or dates exit 1 without a report.
Command usage errors exit 2. See the [CI example](../how-to/reconcile-releases.md).

## `vexcalibur verify-snapshot`

```text
vexcalibur verify-snapshot FILE --sha256 HEX --snapshot-at YYYY-MM-DDTHH:MM:SSZ --max-age-seconds N
```

Check the digest and age of a nonempty local regular file up to 4 GiB.
No database is required. The command never fetches or updates a snapshot.
Use a local filesystem: explicit Windows network and device paths are
rejected, but mapped drives, mounts and symlinks can still reach remote
storage. Never redirect output or errors into the input. A shell can
truncate it before Vexcalibur starts.

Authenticate the expected digest and source timestamp separately before
running the check. A match covers only the bytes read at verification time.
It does not establish the file's origin, format, or coverage.

- `--sha256`: 64 hexadecimal digits, case-insensitive.
- `--snapshot-at`: source timestamp in UTC, not the file's modification time.
- `--max-age-seconds`: integer from 1 through 86,399,999,999,999. The snapshot
  may be exactly this old when verification finishes.

| Exit status | Meaning |
| --- | --- |
| 0 | Verification succeeded. The command prints a human-readable digest, size in bytes, and age. |
| 1 | Verification failed. Examples include an unreadable file, a malformed or mismatched digest, an invalid or future timestamp, or a snapshot older than the limit. |
| 2 | CLI usage error, such as a missing argument or option, an unknown option, or an invalid age limit. |

## `vexcalibur query-osv`

Queries an OSV-compatible service for one or more package URLs.

```text
vexcalibur query-osv [OPTIONS] PURL...
```

### Arguments

| Argument | Required | Description |
| --- | --- | --- |
| `PURL...` | Yes | One or more values accepted by `packageurl-python`. Include a version for a version-specific query. |

An invalid package URL is rejected before a request is sent.

### Options

| Option | Default | Description |
| --- | --- | --- |
| `--osv-url TEXT` | `https://api.osv.dev` | OSV API base URL. Set this for a private mirror. |
| `--allow-public-osv` | Off | Consent to send package URLs to public OSV. |
| `--help` | — | Print help and exit. |

The public default fails unless `--allow-public-osv` is present. A private endpoint does not require that flag.

An OSV URL must use HTTPS and include a hostname. HTTP is accepted only for a loopback host such as `localhost`, `127.0.0.1`, or `::1`. User information, query strings, and fragments are rejected. The endpoint must implement `/v1/querybatch`.

Success produces one line per input:

```text
pkg:pypi/django@1.2: VULN-ID-1, VULN-ID-2
pkg:pypi/example@1.0.0: no vulnerabilities found
```

Live IDs and ordering may change.

IDs are printed as literal text rather than Rich markup. The response parser
normalizes Unicode canonical equivalents and rejects IDs containing terminal
controls, bidi controls, or line separators before they can reach a terminal,
CI log, or VEX document.

### Exit behavior

| Condition | Status | Error prefix or output |
| --- | --- | --- |
| All queries succeed | `0` | One standard-output line per PURL |
| Missing argument or invalid PURL | `2` | Typer usage or parameter message |
| Public OSV without consent | `1` | `OSV query failed:` |
| Invalid URL, HTTP failure, bad response, or pagination failure | `1` | `OSV query failed:` |

(scan-cli)=
## `vexcalibur scan`

```text
vexcalibur scan [OPTIONS] [INPUT_FILE]
```

List package and advisory matches without generating VEX. See
[Scan an SBOM](../how-to/scan-sbom.md) for offline and CI examples.

### Scan inputs

Choose one {ref}`inventory <generate-inventory>`: a CycloneDX or SPDX file, or
`--github-repo OWNER/REPO`. GitHub uses the same `--github-api-url`,
`--github-token-env` and `--gh-auth`/`--no-gh-auth` settings as `generate`.
Fetching the repository SBOM requires network access even with local
findings. It doesn't authorize public OSV queries. The GitHub reader
excludes the repository itself from both the scanned and skipped counts.

Choose one {ref}`finding source <generate-finding-source>`:

- `--findings-file PATH` matches [local findings](local-findings.md) by component reference.
  Add `--offline` to require a local inventory too.
- `--osv-url URL` sends package queries to a private mirror. Set
  `--osv-source-name` and `--osv-source-url` together to override the
  provenance shown in results.
- `--allow-public-osv` permits sending package URLs and versions to public OSV.
  Without consent the public query fails.

### Scan exit status

`--format table` (default) prints coverage, skips and matches to stdout.
Use `--format json` for automation. Check the exit status before parsing.

| Status | Meaning |
| --- | --- |
| 0 | Complete scan. An empty `matches` array means the selected source returned no matches for the scanned packages. |
| 3 | Incomplete scan. The result includes skipped components even if there are no matches. |
| 2 | Invalid options, configuration or input, including an inventory with no usable versioned packages. |
| 1 | Lookup or output failure. |

For 1 and 2, read stderr and discard stdout. A failed lookup isn't a
negative result. Neither 0 nor 3 tells you how many advisories matched.

### Scan JSON (schema 1)

| Field | Meaning |
| --- | --- |
| `schema_version` | Integer `1`. |
| `scanned_count` | Number of components checked, including those without matches. |
| `complete` | Boolean. True when no components were skipped. It says nothing about how current or comprehensive the source is. |
| `skipped` | Array of objects with `reason` (`missing_purl` or `missing_version`) and nullable strings `component_ref`, `name` and `purl`. |
| `matches` | Array of component and advisory pairs. A shared advisory appears for each matching component. |

Each match identifies the component by `component_ref`, `name`, versioned
`purl` and installed `version`. The advisory has an `id`, `source_name` and
`source_url`. These fields are strings. Matches sort by PURL, advisory ID,
component reference, source name and source URL, in that order.

`aliases`, `severity` and `fixed_versions` are arrays of strings or `null`
(`unknown` in the table). An empty `fixed_versions` array (`none`) means
the source explicitly reports no fix. Missing fix data doesn't mean that.
OSV fixes come from package-specific SEMVER or ECOSYSTEM ranges, not Git
commit IDs. Check that a fix applies to your release line before upgrading.

When an affected package lacks a PURL, Vexcalibur can match the ecosystem
and package name for crates.io, Go, Maven, npm, NuGet, PyPI and RubyGems.
This fallback doesn't apply to packages with qualifiers or subpaths.

### Scan limits

The inventory limit is 10 MiB and 10,000 components. A local findings
file can contain up to 10,000 findings in 5 MiB. OSV scans fetch
details for up to 1,000 distinct advisory IDs. Those requests share the
batch query's {ref}`time and response budgets <cli-resource-limits>`.
Each advisory can contain up to 4,096 records across affected packages,
ranges, events and severity lists. Each severity list allows 256 entries.

OSV advisory IDs can contain up to 512 characters. The scan format
allows up to 1,024 characters per advisory ID or detail string.
Advisory IDs must use printable, NFC-normalized text without leading
or trailing whitespace.
Each detail array holds up to 256 strings. Results allow up to 100,000
matches and 25 MiB of serialized JSON,
including space for the CLI newline. The table has its own 25 MiB cap.
Exceeding a limit fails the scan instead of silently truncating it.

## `vexcalibur generate`

Generates CycloneDX 1.6, OpenVEX 0.2.0, CSAF 2.0, or SPDX 3.0.1 VEX JSON.

```text
vexcalibur generate [OPTIONS] [INPUT_FILE]
```

(generate-inventory)=
### Inventory input

Provide exactly one inventory source:

| Input | Description |
| --- | --- |
| `INPUT_FILE` | Readable CycloneDX JSON or XML, SPDX 2.3 JSON, or SPDX 3 JSON-LD file |
| `--github-repo OWNER/REPO` | GitHub Dependency Graph SBOM |

Local input accepts CycloneDX 1.4, 1.5, and 1.6, SPDX 2.3 JSON, and SPDX 3.0.1 JSON-LD. JSON must be UTF-8. XML content is CycloneDX and must have a CycloneDX `bom` root in the matching namespace. Parser-detected encodings such as UTF-16 are accepted. A JSON document selects its format from one top-level marker: `bomFormat` for CycloneDX, `spdxVersion` for SPDX 2, or `@graph` for SPDX 3. A document carrying markers for multiple formats is rejected instead of guessed.

XML input rejects DTD, entity, and external-reference declarations.

Local inventory input must resolve to a regular file. A symbolic link to a regular file is accepted; FIFOs, devices, sockets, directories, and links to those objects are rejected before content is read. Vexcalibur reads at most 10 MiB from the same opened descriptor that it inspects. GitHub report downloads have the same byte limit.

JSON input rejects duplicate object keys, more than 100 nested arrays or objects, and integer literals longer than 1,000 decimal digits. A document may contain at most 10,000 components. CycloneDX component nesting is limited to 50 levels. Parsed components with package URLs must have unique references.

SPDX 2 input requires `spdxVersion: SPDX-2.3` and a `packages` array. Package
URLs come from `externalRefs` entries with category `PACKAGE-MANAGER` and type
`purl`. `SPDXID` supplies the component reference, and `versionInfo` supplies
a version for an unversioned package URL. Local files keep repository packages
with package URLs. See [Use an SPDX 2.3 SBOM as input](../how-to/use-spdx2-sbom-input.md)
for matching rules and limits.

SPDX 3 input must declare the SPDX 3.0.1 JSON-LD context string as its `@context`. The loader reads `software_Package` elements from `@graph`, including the derived `ai_AIPackage` and `dataset_DatasetPackage` types: the package URL comes from `software_packageUrl` or an `externalIdentifier` entry of type `packageUrl` (inline, or a reference to an `ExternalIdentifier` in `@graph`), equivalent values collapse, and distinct values for one package are rejected. The `spdxId` becomes the component reference, `software_packageVersion` supplies a version for an unversioned package URL, and packages without package URLs are omitted.

This extracts package identities from the supported compact JSON form; it
does not validate the full SPDX document or perform general JSON-LD expansion.
Every graph node must have a string `type`. Contexts and referenced documents
are never fetched. A missing or blank `spdxId` falls back to the canonical
package URL; otherwise its outer whitespace is removed.

Package definitions must be top-level `@graph` entries; inline packages are
rejected. External identifier references must resolve locally, even when a
direct package URL is present. Duplicate external identifier node IDs are
rejected. Expanded canonical package URLs are limited to 10 MiB across all
packages, counting repeated references once per package.

GitHub input requests an asynchronous SPDX 2.3 JSON report and extracts package URL references. The repository package itself and packages without package URLs are omitted. A package with multiple distinct package URL references is rejected.

`--github-repo` selects a repository, not a commit, tag, build, or deployed
environment. Its dependency graph may include development dependencies and
entries retained from removed manifests. Vexcalibur does not compare that
inventory with a checkout, discard entries it considers stale, or filter it to
runtime dependencies.

For VEX about a particular artifact, supply a CycloneDX SBOM generated for that
artifact. Input validation and a successful execution report do not prove
that an inventory matches the artifact. See {ref}`Inventory scope <inventory-scope>`.

(generate-finding-source)=
### Finding source

Choose one source mode:

| Mode | Options | Network behavior |
| --- | --- | --- |
| Local findings | `--findings-file PATH`; normally paired with `--offline` | Does not construct an OSV client |
| Private OSV | `--osv-url URL` | Sends inventory to that endpoint |
| Public OSV | `--allow-public-osv` | Sends inventory to `https://api.osv.dev` |

`--offline` currently requires `--findings-file`. A findings file cannot be
combined with `--osv-url`, either `--osv-source-*` option, or
`--allow-public-osv`.

Public OSV findings identify their source as `OSV` at `https://osv.dev/`. A
custom endpoint instead uses `OSV-compatible mirror` and its canonicalized
base URL. To keep a private endpoint out of the document, provide both
`--osv-source-name` and `--osv-source-url` as a public provenance alias.
Vexcalibur never invents that alias. The alias URL must be absolute HTTPS and
must not contain credentials, a query, or a fragment. The `OSV` name and every
HTTPS URL on the official `osv.dev` origin are reserved for canonical public
OSV provenance.

OSV generation needs at least one versioned component with a package URL. A version may come from the PURL, CycloneDX `version`, SPDX 2 `versionInfo`, or SPDX 3 `software_packageVersion`. When an inventory supplies both an explicit version and a PURL version, their decoded values must match. The command rejects a contradiction and fails instead of treating an empty query set as authoritative.

An explicit empty local findings array is valid for CycloneDX output. OpenVEX,
CSAF, and SPDX 3 reject it because their standalone VEX documents need at
least one statement or vulnerability assertion.

### Options

| Option | Default | Description |
| --- | --- | --- |
| `--output PATH`, `-o PATH` | Standard output | Write VEX JSON to a file. |
| `--execution-report PATH` | — | On Linux and macOS, atomically write a bounded, versioned generation summary. |
| `--timestamp TEXT` | Current UTC time | ISO-8601 document timestamp. With `--previous`, supplies the revision time. |
| `--format cyclonedx\|openvex\|csaf\|spdx3` | `cyclonedx` | Select the output format. |
| `--author TEXT` | — | OpenVEX document author; required for OpenVEX. |
| `--author-role TEXT` | — | Optional OpenVEX document author role. |
| `--document-id TEXT` | Content-derived or inherited | OpenVEX document IRI. Setting it alone starts version 1. |
| `--previous PATH` | — | Revise an OpenVEX document from a regular file (UTF-8 JSON, at most 25 MiB). |
| `--creator TEXT` | — | SPDX document creator name; required for SPDX 3. |
| `--csaf-version TEXT` | `2.0` | CSAF version; only `2.0` is accepted. |
| `--csaf-document-id TEXT` | — | CSAF tracking ID; required for CSAF. |
| `--csaf-document-title TEXT` | — | CSAF document title; required for CSAF. |
| `--csaf-publisher-name TEXT` | — | CSAF publisher name; required for CSAF. |
| `--csaf-publisher-namespace TEXT` | — | Normalized absolute HTTP(S) publisher URL; required for CSAF. |
| `--csaf-publisher-category TEXT` | — | CSAF publisher category; required for CSAF. |
| `--csaf-document-status TEXT` | `draft` | CSAF status: `draft`, `final`, or `interim`. |
| `--findings-file PATH` | — | Local findings JSON. |
| `--offline` | Off | Disable network finding sources; requires local findings. |
| `--osv-url TEXT` | Public OSV when no local findings are selected | OSV-compatible base URL. |
| `--osv-source-name TEXT` | Endpoint-derived | Public source name alias; requires `--osv-source-url`. |
| `--osv-source-url TEXT` | Endpoint-derived | Public HTTPS source URL alias; requires `--osv-source-name`. |
| `--allow-public-osv` | Off | Consent to send the inventory to public OSV. |
| `--github-repo OWNER/REPO` | — | Fetch a GitHub Dependency Graph SBOM instead of reading `INPUT_FILE`. |
| `--github-api-url TEXT` | `https://api.github.com` | GitHub REST API base URL. |
| `--github-token-env NAME` | — | Read the GitHub token from this environment variable. |
| `--gh-auth`, `--no-gh-auth` | Enabled | Enable or disable fallback to `gh auth token`. |
| `--help` | — | Print help and exit. |

The GitHub API URL must use HTTPS and must not contain user information, a query string, or a fragment. For GitHub Enterprise, pass its API base path, such as `https://github.example.test/api/v3`.

When `--github-token-env` is absent, token lookup checks `GH_TOKEN` and `GITHUB_TOKEN` for `api.github.com`. It then tries `gh auth token --hostname HOST` if fallback is enabled.

Public repositories may work anonymously. Token-backed requests need repository `Contents: read` permission.

`--github-repo` cannot be combined with `--offline` because fetching the SBOM uses the network. Public OSV consent remains separate.

`--author`, `--author-role`, `--document-id`, and `--previous` are valid only
with `--format openvex`. See [Revise a document](revise-a-document).
`--creator` is valid only with `--format spdx3`, which requires it.

The `--csaf-*` options are valid only with `--format csaf`. CSAF requires the
document ID, title, publisher name, publisher namespace, and publisher
category. The namespace must be an absolute normalized HTTP(S) URL controlled
by the publisher. Use ASCII RFC 3986 syntax, with IDNA for internationalized
hosts and percent encoding for non-ASCII path characters. Publisher category
accepts `coordinator`, `discoverer`, `other`, `user`, or `vendor`; `translator`
is not supported. Document IDs cannot contain line terminators.

Format metadata is checked before Vexcalibur fetches a GitHub SBOM or queries
OSV.

### Output

Without `--output`, JSON goes to standard output. With it, the command writes the file and prints no success message.

Generation rejects serialized output larger than 25 MiB, measured as UTF-8,
before writing it to standard output or a file. Built-in renderers first apply
an allocation-free conservative estimate for repeated, escaped, and derived
strings. That estimate can reject an input whose eventual grouped document
would be smaller than 25 MiB. Every renderer, including a custom Python
renderer, remains subject to the exact post-render UTF-8 limit.

`--output` overwrites an existing file without prompting. Its parent directory
must already exist. When `--execution-report` is absent, the write is not
atomic. With `--previous`, neither `--output` nor `--execution-report` may
point to the previous document, even through a link. Don't redirect standard
output to that file either: the shell can truncate it before Vexcalibur runs.

When report mode also uses `--output`, Vexcalibur binds both paths to verified
parent directories on Linux and macOS, then replaces them from private
temporary files. Each
published file has mode `0600`; existing ownership and mode are not preserved.
Replacing a symbolic link or hard-link path replaces that directory entry
rather than writing through it. An existing output or report path must be a
regular file or symbolic link. Directories, FIFOs, sockets, and devices fail
before generation with a `Could not prepare generate outputs:` error.
The parent filesystem must support descriptor-relative file operations and a
directory `fsync`. A failure to flush a directory makes the command fail.

Without `--output`, VEX bytes go directly to standard output and are flushed
before the report is published. Vexcalibur does not stage that stream and
cannot set the mode of a shell redirection target.

The `vexy` compatibility command differs: it refuses an existing file unless
`--force` is present.

CSAF file output also enforces the standard basename derived from the document
ID. Lowercase the ID, replace each run matching `[^+\-a-z0-9]+` with one
underscore, and append `.json`. For example, `ACME VEX:2026/001` requires
`acme_vex_2026_001.json`. The rule does not apply to standard output.

OSV-derived entries use analysis state `in_triage`. Local findings may set any supported domain state.

`--execution-report` writes a bounded JSON summary after the selected VEX
document has been rendered and emitted. The summary contains counts, source
categories, the output format, the installed package version, and the exact
document digest and byte size. It omits package names and URLs, vulnerability
IDs, repository names, filesystem paths, provider URLs, credentials, and
exception text.

The option fails on Windows before it touches the requested report. See the
[generation execution report](execution-report.md) for the schema and failure
behavior.

CycloneDX output preserves those state names. OpenVEX maps them to its
four-status model and requires state-specific evidence. CSAF maps them to
product-status lists and scopes remediations, flags, and impact threats
to the products they cover. SPDX 3 maps them to the security
profile's four VEX relationship classes with the same evidence rules as
OpenVEX. OpenVEX and SPDX 3 reject nonidentical assertions for one
vulnerability and product. CSAF can group same-status provenance and
evidence, but rejects contradictory effective statuses for that pair. Read the
[CycloneDX](cyclonedx-vex-output.md), [OpenVEX](openvex-output.md),
[CSAF](csaf-output.md), or [SPDX 3](spdx3-output.md) output reference for the
exact contract.

### Exit behavior

| Condition | Status | Error prefix |
| --- | --- | --- |
| Generation succeeds | `0` | JSON on standard output or in `--output` |
| Bad timestamp or unknown option | `2` | Typer usage or parameter message |
| Missing or conflicting input/source options | `1` | `Invalid generate options:` |
| Invalid local SBOM or unqueryable inventory | `1` | `SBOM ingest failed:` |
| GitHub configuration, request, or SPDX failure | `1` | `GitHub SBOM ingest failed:` |
| Invalid local findings | `1` | `Local findings ingest failed:` |
| Public OSV without consent or invalid OSV URL | `1` | `VEX generation failed:` |
| OSV request or response failure | `1` | `OSV query failed:` |
| Findings cannot form the selected VEX format | `1` | `VEX generation failed:` |
| Missing or nonreplaceable VEX output destination in report mode | `1` | `Could not prepare generate outputs:` |
| Output write failure | `1` | `Could not write VEX output` |
| Unsafe, missing-parent, or unsupported execution report destination | `1` | `Could not prepare generate outputs:` |
| Execution report requested on Windows | `1` | `Could not prepare generate outputs:` |
| Execution report construction failure | `1` | `Could not create execution report:` |
| Execution report write failure | `1` | `Could not write execution report` |
| Output finalization or cleanup failure | `1` | `Could not finalize generate outputs:` |

A finalization failure can leave the VEX document in place. Vexcalibur removes
its published report when it can, but a cleanup failure makes either
destination indeterminate. Treat the operation as failed and inspect both paths
before reusing the directory.

(cli-resource-limits)=
### Resource limits

The CLI uses these fixed client defaults:

| Boundary | Default limit |
| --- | --- |
| OSV request I/O | 30-second HTTPX timeout per request phase; no automatic retry |
| Complete OSV client operation | 120-second wall-clock deadline |
| One encoded OSV response, including an error or redirect body | 8 MiB |
| Encoded OSV responses across one client operation | 64 MiB |
| One decoded OSV response, including an error or redirect body | 8 MiB |
| Decoded OSV responses across one client operation | 64 MiB |
| OSV pagination | 100 rounds; page tokens no longer than 4,096 characters |
| OSV queries | 10,000 per operation; requests are split into ordered chunks of at most 1,000 |
| OSV vulnerability data | IDs no longer than 512 characters; 10,000 unique IDs per query; 100,000 query-and-ID results per operation |
| OSV-to-component expansion | 100,000 findings, checked before findings are materialized |
| Built-in pre-render estimate and exact serialized VEX | 25 MiB UTF-8 budget; the conservative estimate may reject earlier |
| Generation execution report | 16 KiB UTF-8, including its trailing newline |
| Report-mode coordination lock | 10-second wait for each destination directory or per-report stdout sequence lock |
| GitHub SBOM API and report download | 30 seconds per request; at most 30 report polls; one-second default delay; numeric `Retry-After` capped at 10 seconds; report polling is the only retry |

`OsvClient` callers may lower or raise its constructor limits. Encoded and
decoded response limits are configured independently. The 1,000-query
chunk size, 100,000-finding expansion limit, and 25 MiB output limit are fixed
generation boundaries in this release.

## Shell completion

Both executables provide Typer's completion options:

| Option | Behavior |
| --- | --- |
| `--install-completion` | Install completion for the current shell. |
| `--show-completion` | Print the completion script for review or customization. |

Use the option on the executable itself, for example `vexcalibur --show-completion`.

## `vexy`

The compatibility executable maps selected legacy-style flags to the current generator. It writes CycloneDX 1.6 JSON only.

```text
vexy [OPTIONS]
```

It does not restore Sonatype OSS Index behavior, CycloneDX XML VEX output, or CycloneDX 1.4 VEX output.

### Compatibility options

| Option | Default | Behavior |
| --- | --- | --- |
| `-c PATH`, `--config PATH` | — | Accepted but not read. Legacy credentials and sources are ignored. |
| `-i PATH`, `--in-file PATH` | Required | CycloneDX JSON or XML, SPDX 2.3 JSON, or SPDX 3 JSON-LD path. Standard input (`-`) is rejected. |
| `--format TEXT` | `json` | Only `json` is accepted. |
| `--schema-version TEXT` | `1.6` | Only `1.6` is accepted. |
| `-o PATH`, `--o PATH`, `--output PATH` | `cyclonedx-vex.json` | Output path. Use `-` for standard output. |
| `--force` | Off | Replace an existing output file. |
| `-q` | Off | Accepted; there is no progress output to suppress. |
| `-X` | Off | Print compatibility diagnostics to standard error. |
| `--timestamp TEXT` | Current UTC time | ISO-8601 document timestamp. |

The current Vexcalibur source options are also accepted: `--findings-file`,
`--offline`, `--osv-url`, `--osv-source-name`, `--osv-source-url`, and
`--allow-public-osv`. The same trust boundary and option conflicts apply as for
`vexcalibur generate`.

### Offline migration example

<!-- vexy-compat-offline-example:start -->
```bash
vexy \
  -c legacy-config.yml \
  -i sbom.xml \
  --format json \
  --schema-version 1.6 \
  --output - \
  --offline \
  --findings-file findings.json \
  --timestamp 2026-06-23T00:00:00Z
```
<!-- vexy-compat-offline-example:end -->

Success writes CycloneDX 1.6 JSON to standard output.

### Exit behavior

| Condition | Status | Error prefix or output |
| --- | --- | --- |
| Generation succeeds | `0` | JSON on standard output or in the selected file |
| Missing input, standard-input request, unsupported format/schema, existing output, or bad timestamp | `1` | `vexy compatibility failed:` |
| Conflicting source options | `1` | `vexy compatibility failed:` |
| Invalid SBOM | `1` | `SBOM ingest failed:` |
| Invalid local findings | `1` | `Local findings ingest failed:` |
| Public OSV without consent or invalid OSV URL | `1` | `VEX generation failed:` |
| OSV request or response failure | `1` | `OSV query failed:` |
