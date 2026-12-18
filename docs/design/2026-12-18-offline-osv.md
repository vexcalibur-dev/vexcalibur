# Design: matching packages against offline OSV snapshots

> **Summary:** Can a disconnected runner discover advisory matches without
> sending its inventory anywhere? Test OSV-Scanner against local exports
> before building a matcher. Whether it can report coverage precisely enough
> for VEX generation remains open.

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
| Match in Python using ecosystem libraries | Only for ecosystems we implement and test | Keeps installation simple for users but makes Vexcalibur responsible for interpreting ranges and package identities. |

[OSV-Scanner's offline mode](https://google.github.io/osv-scanner/usage/offline-mode/)
reads per-ecosystem archives and doesn't support commit-level scanning.
Its vulnerability-only offline option can still allow other network
requests, so it isn't a substitute for full offline mode. The documentation
doesn't establish how to account for every package in a mixed inventory.

## Proposed snapshot lifecycle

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
   Compare the source timestamp, not the file copy time, with an explicit
   maximum age. Reject stale, future-dated or unverifiable snapshots.
5. If a refresh fails, keep the previous snapshot active. Recheck its age
   before use. An operator can select a previously verified snapshot to
   recover from a bad update without changing its original timestamp.

Report unsupported ecosystems, missing archives and unsupported ranges
separately. A partial scan can show observed matches but can't give a
complete negative result. Stop generation before writing a document if
the provider can't account for every requested package.

## Recommendation and validation

Try the external matcher first with synthetic fixtures and networking
disabled. Run the same fixtures through the CLI and supported Python API.
Record the matcher version, snapshot digest and expected package pairs so
another maintainer can repeat the comparison.

| Test | Evidence needed before adoption |
| --- | --- |
| Multiple installed versions and repeated package URLs | Preserve each component reference and advisory relationship. |
| Explicit versions, introduced, fixed and last-affected boundaries | Compare against reviewed expectations for each ecosystem, including prereleases. |
| Withdrawn records and aliases | Exclude withdrawn records and retain aliases without inventing extra findings. |
| Unknown package type, absent ecosystem and Git ranges | Distinguish each coverage gap from a supported package with no matches. |
| Expired snapshot, wrong digest and interrupted replacement | Reject unusable input and leave the last verified snapshot intact. |
| Network disabled, matcher missing or timed out | Complete valid local lookups without network access and surface operational failures without fallback. |

## Open questions

- Can the matcher preserve component identity and expose every coverage
  gap? If the fixture comparison fails, test an in-process library for
  the affected ecosystem before writing version comparison code.
- Is an optional executable acceptable on all supported platforms?
  Measure installation size, peak memory and scan time on representative
  exports before the maintainer chooses a distribution method.
- Who authenticates the manifest, and how old may it be? The maintainer
  needs to decide whether callers must supply both policies or can rely
  on project defaults. Registry transport can wait until the local format
  works without registry credentials.

## Outcome

2026-12-18: Proposed an offline matcher comparison. No runtime dependency,
snapshot format or public interface has been selected.
