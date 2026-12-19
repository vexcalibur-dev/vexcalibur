# Offline OSV-Scanner comparison, 2026-12-18

OSV-Scanner found the expected PyPI versions, but its exit status and JSON
didn't establish complete coverage. In particular, a scan with matches
returned status 1 even when the npm database was missing. Don't use this
combination alone to clear a review or publish VEX.

This experiment informs [the offline OSV design](../../design/2026-12-18-offline-osv.md)
and [#216](https://github.com/vexcalibur-dev/vexcalibur/issues/216).
It tests the scanner directly, not a Vexcalibur provider.

## Results

The [fixture generator](offline_osv_inputs.py) creates six synthetic
advisories. Numbers below are the final digits of their `PYSEC-2026-` IDs.
The scanner's status codes here are **not** Vexcalibur's exit codes.

| Input | Status | Observation |
| --- | --- | --- |
| `boundaries` | 1 | 0.9 matched 5; 1.0 matched 1 and 5; 1.5 matched 1 and 2; 2.0rc1 matched 1; 2.0 matched none. |
| `normalized` | 1 | `Demo_Pkg` matched 1 and 2 under the canonical name `demo-pkg`. |
| `duplicates` | 1 | Two component references with the same package URL produced one package. The output lacked both references. |
| `identity` | 1 | Five inputs produced four rows. The qualifier and subpath survived, and both rows matched 1 and 2. |
| `negative` | 0 | A different PyPI package had no matches. |
| `git_only` | 0 | The package with only a Git range had no matches and no coverage warning. |
| `unknown` | 0 | The generic package appeared with an empty ecosystem. A diagnostic said it was filtered. |
| `mixed` | 1 | The PyPI package matched 1 and 2. The filtered generic package still appeared in JSON. |
| `missing` | 127 | The npm database was absent. The scanner still emitted package JSON. |
| `mixed_missing` | 1 | The same missing database produced a diagnostic alongside the PyPI matches. JSON didn't flag the lookup failure. |

Record 1 retained its CVE alias. Record 2 used an explicit version.
The withdrawn record 3 and Git range 4 didn't appear among the matches.
Record 5 included its last affected version. Record 6 isolates the
Git-only case. [Upstream offline documentation](https://google.github.io/osv-scanner/usage/offline-mode/)
excludes commit-level scanning.

## Reproduce

Use Bash on Linux x86-64 from the repository root. This run used Python
3.10.12, Bubblewrap 0.6.1 with user namespaces enabled, and the static
`osv-scanner_linux_amd64` binary from [OSV-Scanner v2.8.0](https://github.com/google/osv-scanner/releases/tag/v2.8.0)
(SCALIBR 0.5.4). The fixture generator is from commit
`65ddce961c1a651fad584845f350c78fd9c177dc`.

Place the executable on PATH as `osv-scanner`. The commands check its
digest and the archive digest, require no credentials or network access,
and remove only the temporary fixture directory on exit. Bubblewrap is
for this experiment only. The scanner sees read-only fixtures, a private
network namespace and an empty temporary filesystem.

```bash
(
  set -eu
  scanner=$(command -v osv-scanner)
  printf '%s  %s\n' 8ef2f8645e489d8801cfa658c6e7baca2a51e8972170a09e80bedd4ccb768494 "$scanner" |
    sha256sum -c -
  generator="$PWD/docs/planning/evidence/offline_osv_inputs.py"
  work=$(mktemp -d)
  trap 'find "$work" -depth -delete' EXIT
  cd "$work"
  python3 "$generator"
  printf '%s  %s\n' 11cc848c6b14af6923b2f0925af7284bba3b0f44ca0022b7006e63982e1904e9 db/osv-scalibr/PyPI/all.zip |
    sha256sum -c -
  for input in *.cdx.json; do
    status=0
    bwrap --unshare-all --die-with-parent --clearenv --setenv HOME /tmp \
      --setenv OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY /fixtures/db \
      --ro-bind "$work" /fixtures --ro-bind "$scanner" /scanner \
      --tmpfs /tmp --dev /dev --proc /proc --chdir /fixtures \
      /scanner scan source --offline --format json --all-packages "$input" || status=$?
    printf '%s: %s\n' "$input" "$status"
  done
)
```

The loop prints results for inspection, not a pass or fail verdict.
These small synthetic archives don't measure production-scale memory,
archive authenticity, refresh safety or other ecosystems' version rules.
The next comparison needs an independent account of which ranges and
packages the matcher evaluated.
