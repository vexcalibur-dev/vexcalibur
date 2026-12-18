---
orphan: true
---

# Triage decisions

A triage file records reviews to compare with a new scan. Reconciliation
reads the file locally. It doesn't change the file, query a provider, or
publish VEX.

## Two releases

Suppose release A contains versions 1 and 2 of `demo`. Both match `ADV-1`.
The review team found the vulnerable code in version 1. The build for
versions 2 and 3 excludes it.

```json
{
  "decisions": [
    {
      "decision_id": "review-1",
      "advisory_id": "ADV-1",
      "purl": "pkg:generic/demo@1",
      "analysis_state": "exploitable",
      "source": "Review team, ticket 41"
    },
    {
      "decision_id": "review-2",
      "advisory_id": "ADV-1",
      "purl": "pkg:generic/demo",
      "allow_broad": true,
      "versions": ["2", "3"],
      "analysis_state": "not_affected",
      "justification": "vulnerable_code_not_present",
      "source": "Review team, ticket 42",
      "expires": "2026-05-01"
    }
  ]
}
```

As of 2026-04-01, release A needs no new reviews. It still has one
`exploitable` match.

Release B drops version 1 and adds version 4. The scan also reports
`ADV-2` for version 2. On the same date, the results are:

| Advisory | Version | Outcome | Reason |
| --- | --- | --- | --- |
| `ADV-1` | 2 | `reviewed` | `review-2` applies. |
| `ADV-1` | 4 | `new` | The review covers only versions 2 and 3. |
| `ADV-2` | 2 | `new` | Neither decision covers this advisory. |

`review-1` has no current match. That doesn't establish a fix.

## File format

The file must resolve to a regular file containing at most 5 MiB of UTF-8
JSON. A symbolic link to a regular file is valid. The only top-level field
is `decisions`, an array of zero to 10,000 objects. Unknown fields,
duplicate keys, and explicit nulls are invalid. JSON allows at most 100
nested arrays or objects and 1,000 decimal digits per integer.

Text must be nonempty and printable, without surrounding whitespace.
These fields describe one decision:

| Field | Required | Meaning |
| --- | --- | --- |
| `decision_id` | Yes | Unique text identifier in this file, at most 128 characters. |
| `advisory_id` | Yes | Case-sensitive advisory ID in Unicode NFC, at most 1,024 characters. No alias lookup. |
| `purl` | Yes | Canonical package URL, at most 65,536 characters. A version selects the entire URL, including qualifiers and subpath. |
| `analysis_state` | Yes | `exploitable`, `resolved`, `not_affected`, `false_positive`, or `in_triage`. |
| `source` | Yes | Text identifying the review, such as a ticket reference. |
| `justification` | Only for `not_affected` | One [structured reason](justifications). Required for that state and invalid for all others. |
| `expires` | No | First date the review no longer applies, as a `YYYY-MM-DD` string. Omission means no expiry. |
| `allow_broad` | For a versionless URL | Boolean, default `false`. Must be `true` without a version and `false` or absent with a version. |
| `versions` | No | Only for a versionless URL. An array of 1 to 1,000 distinct strings compared literally with decoded package versions. No ranges or wildcards. |

## Selection and precedence

```{warning}
Without `versions`, a broad decision also covers future versions.
Even with a version list, omitted qualifiers can match other builds.
```

The advisory ID must match. As with [local findings](matches-across-versions),
a versionless URL selects the same type, namespace, name, and subpath.
Every qualifier in the selector must match. The package can have additional
qualifiers. For example, `?arch=amd64` also matches
`?arch=amd64&distro=sid`.

Exact decisions override all broad decisions for the pair, even if the
exact review has expired. File order and qualifier count never break ties.
The first applicable rule determines the outcome:

| Condition | Outcome |
| --- | --- |
| No decision covers this pair. | `new` |
| More than one candidate remains, even if they agree. | `ambiguous` |
| The comparison date is on or after `expires`. | `expired` |
| The review is still open. | `in_triage` |
| One current decision remains. | `reviewed` |

## Results and CI

Invalid input or a limit violation stops reconciliation without a result.
Otherwise, check `coverage` first. Both `incomplete` and `unknown` mean CI
can't clear the scan, even when `review_count` is zero.

With `complete` coverage, `needs_review` means at least one observed pair
lacks a current decision. `review_count` counts those pairs.
`reviewed_by_state` counts applied decisions by state, once per pair.
A policy that blocks known affected packages must also check
`exploitable` in that count. States with no matches are absent.

The JSON report includes the comparison date (`as_of`) and one entry in
`matches` per distinct advisory and versioned package URL. Only
`reviewed` entries have a non-null `applied_id` and `analysis_state`.
`candidate_ids` lists the decisions considered after exact overrides;
`overridden_ids` lists the broad reviews they displaced.
Each ID refers to a record in `decisions`. `unmatched_decisions` lists
IDs whose scope covered no observed pair. The report contains package
inventory and review evidence, so keep it out of public logs.

Scan input permits up to 100,000 pairs and 25 MiB of combined UTF-8
identifiers and URLs before deduplication. Broad selectors share a limit
of 100,000 comparisons. Each distinct pair with the same advisory and
package identity counts before filtering on versions and qualifiers.
