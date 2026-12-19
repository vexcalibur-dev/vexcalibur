# Design: matching packages against offline OSV snapshots

> **Summary:** Can a disconnected runner discover advisory matches without
> sending its inventory anywhere? OSV-Scanner found matches offline but
> didn't reliably distinguish partial coverage. The leading option is an
> optional Python provider with a locally built index.

## Record

| Field | Value |
| --- | --- |
| Date | 2026-12-18 |
| Status | In review |
| Owner | Vexcalibur maintainer |
| Author | Codex |
| Related | [Offline OSV matching (#216)](https://github.com/vexcalibur-dev/vexcalibur/issues/216) |
| Decision | Not decided |

## Problem

Today a disconnected runner can [scan with local findings](../how-to/scan-sbom.md)
if someone has already identified the matches. A runner with only an SBOM
and an OSV export can't do that yet. A missing database for one ecosystem
mustn't turn into a report that says none of its packages matched.

## Goals and non-goals

Determine whether a matcher can explain which packages it checked and
which advisory records it couldn't evaluate. This proposal doesn't
choose a shipping interface, registry transport or exploitability policy.

## Constraints

The [internal requirements](../architecture/quality-attributes.md) separate
inventory access from public lookups. The proposed provider would read a
local snapshot for both scanning and generation. It wouldn't request a
download, contact a mirror or send telemetry. A missing snapshot would
stop the operation. The existing findings file would remain a separate
input choice.

The [provider contract](../reference/provider-contract.md) keeps rendering
out of the matcher. A package match supplies evidence for review. It
doesn't establish whether the application is exploitable.

## Options

| Option | Disconnected discovery | Main tradeoff |
| --- | --- | --- |
| Keep local findings only | No | No new dependency, but another system must supply the matches. |
| Call OSV-Scanner in offline mode | Yes, for supported inputs | Reuses an existing matcher but adds an executable. Verify coverage and component identity before relying on its output. |
| Match in Python using ecosystem libraries | Only for ecosystems we implement and test | Avoids a separate executable but may add Python dependencies for each ecosystem. Vexcalibur must interpret ranges and identities. |

[OSV-Scanner's offline mode](https://google.github.io/osv-scanner/usage/offline-mode/)
reads per-ecosystem archives and doesn't support commit-level scanning.
Its vulnerability-only offline option can still allow other network
requests, so it isn't a substitute for full offline mode. The documentation
doesn't establish how to account for every package in a mixed inventory.

## Proposed snapshot lifecycle

Don't ship a database or create one during installation, startup,
online lookups or local findings processing. Only an explicit import
would create the optional SQLite index. Open it read-only for scans.
If it's absent, explain how to import a snapshot and stop without
creating a file or contacting a service. Deleting the index should
leave all other workflows available.

1. An operator chooses the ecosystems on a connected machine and obtains
   [OSV exports](https://google.github.io/osv.dev/data/) independently of
   the SBOM. Start with per-ecosystem archives. Treat a full export as a
   separate import case until its coverage can be verified.
2. The operator supplies a trusted manifest with each archive's source,
   ecosystem, snapshot time and SHA-256 digest. A digest supplied only by
   the same untrusted transfer can't authenticate the archive.
3. Import into a new directory. Verify the digest and enforce limits on
   entry count, expanded bytes and record size before activation. Reject
   malformed records, duplicate paths and unexpected ecosystem assignments.
   Publish the completed snapshot by changing one local pointer atomically.
4. A scan pins one snapshot for the whole run. Report its digest and age.
   Verify each archive's source timestamp independently. Use the oldest
   timestamp for the snapshot age, never the file copy time. Reject the
   snapshot if any timestamp is missing, untrusted, future-dated or older
   than the operator's maximum age.
5. If a refresh fails, keep the previous snapshot active. Recheck its age
   before use. An operator can select a previously verified snapshot to
   recover from a bad update without changing its original timestamp.

Report unsupported ecosystems, missing archives and unsupported ranges
separately. A partial scan can show observed matches but can't give a
complete negative result. Stop generation before writing a document if
the provider can't account for every requested package.

## Recommendation and validation

The [disconnected scanner experiment](../planning/evidence/2026-12-18-offline-osv.md)
found that a missing database could go unreported in JSON when another
ecosystem had matches. Don't infer coverage from a process exit code or
parse human diagnostics to reconstruct it.

The [Python comparison](../planning/evidence/2026-12-18-univers.md)
preserved component references and reported coverage gaps alongside
matches. Prototype an optional provider with `univers` for ordering and
Vexcalibur responsible for package identity, OSV event semantics and
coverage. Load SQLite and the extra libraries only for this provider.

Publish a matrix of tested ecosystems and range types before choosing
a matcher. Once a provider exists, repeat the tests through the CLI and
supported Python API and compare results, coverage and failures.

| Test | Evidence needed before adoption |
| --- | --- |
| Multiple installed versions and repeated package URLs | Preserve each component reference and advisory relationship. |
| Equivalent names and distinct namespaces, qualifiers or subpaths | Accept ecosystem-specific normalization without merging distinct packages. |
| Explicit versions, introduced, fixed and last-affected boundaries | Compare against reviewed expectations for each ecosystem, including prereleases. |
| Withdrawn records and aliases | Exclude withdrawn records and retain aliases without inventing extra findings. |
| Unknown package type, absent ecosystem and Git ranges | Distinguish each coverage gap from a supported package with no matches. |
| One stale archive among current ones, wrong digest and interrupted replacement | Reject unusable input and leave the last verified snapshot intact. |
| Network disabled, matcher missing or timed out | Complete valid local lookups without network access and surface operational failures without fallback. |

## Open questions

- How should consumers read partial results? [Scan schema 1](../reference/cli.md)
  only records missing package URLs and versions as skips and requires at
  least one scanned package. Test a wholly unsupported inventory and a
  package with both a match and an unevaluable range. Neither may report
  complete coverage. Compare a new schema with failing the entire scan
  before extending the public contract.
- Can the operator verify the timestamp of each export? Check the source
  metadata and how the trusted manifest binds those dates to the digests.
  If freshness can't be established, don't activate the snapshot.
- Which ecosystems can the first provider support? Test real-world
  version syntax, multiple intervals, explicit version lists and alias
  handling before claiming support beyond the synthetic fixtures.
- Is an optional executable acceptable on all supported platforms?
  Measure installation size, peak memory and scan time on representative
  exports before the maintainer chooses a distribution method.
- Who authenticates the manifest, and how old may it be? The maintainer
  needs to decide whether callers must supply both policies or can rely
  on project defaults. Registry transport can wait until the local format
  works without registry credentials.

## Outcome

2026-12-18: The first comparison ruled out using scanner output alone
as evidence of coverage. No runtime dependency, snapshot format or
public interface has been selected.

2026-12-18: The second comparison demonstrated read-only operation and
per-component coverage with a fixture-only Python adapter. The optional
provider remains a proposal.
