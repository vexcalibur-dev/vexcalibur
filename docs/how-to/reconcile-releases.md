# Review matches after a dependency update

Keep a [triage file](../reference/triage.md) in version control. After each
release build, compare the new scan with that file. You don't need to
publish a VEX document or contact a provider to compare results.

## Try two releases offline

From a checkout with Vexcalibur installed, run:

```sh
uv run --frozen python docs/examples/reconcile_releases.py
```

Open [the decisions](../examples/triage.json) alongside
[the example](../examples/reconcile_releases.py). Release 1.0 has three
reviewed matches. One is exploitable, even though none need a new review.

Release 1.1 needs two reviews: the upload decision expired and a new
advisory appeared. The parser review still applies because it explicitly
covers both versions. The decoder decision has no current match. Check
why before retiring it: a missing match doesn't prove a fix.

## Check your own scan in CI

Save the JSON output from `vexcalibur scan` as `scan.json`. Use the
[decision format](../reference/triage.md) to record your own reviews in
`triage.json`. To start with no decisions, use `{"decisions": []}`.

```sh
umask 077
report=$(mktemp) || exit 1
trap 'rm -f -- "$report"' EXIT
vexcalibur reconcile scan.json --triage triage.json --format json >"$report" || exit 1
policy=$(jq -er '
  if .coverage != "complete" then 1
  elif .needs_review then 2
  elif (.reviewed_by_state.exploitable // 0) > 0 then 3
  else 0 end' "$report") || exit 1
exit "$policy"
```

This example uses `jq` and assigns separate exit codes to operational
failure (1), pending review (2), and known exploitable matches (3).
If both policy checks would fail, the first one takes precedence.
Keep the scan and review report private. Inspect `matches` and follow
the decision IDs back to the evidence in `decisions` before changing
the triage file.
