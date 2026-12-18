# CI, release, and recurring automation

Vexcalibur separates deterministic repository checks, untrusted candidate
execution, credentialed publication, and live-service compatibility. A failure
should identify which trust boundary broke instead of collapsing everything
into one privileged job.

## Pull requests and pushes

Development and security checks use Python 3.14. Runtime and native-platform
matrices use the supported Python versions in the table below, and install the
`test` group with the default `dev` group disabled. This keeps development-only dependencies
out of older runtime environments. For local compatibility checks, see the
[Python style policy](python-style.md).

The `CI` workflow runs on pull requests and pushes to `main`:

| Area | Checks |
| --- | --- |
| Quality | Frozen lock, Ruff formatting and linting, strict MyPy |
| Tests | Offline suite and 75% aggregate branch coverage on Python 3.11 through 3.14; critical-file coverage on Python 3.14; changed-line coverage on pull requests |
| Native report behavior | On Windows and macOS, each with Python 3.11 and 3.14: fail-closed source checks plus installed wheel and source distribution checks on Windows; report transactions plus installed wheel and source distribution checks on macOS |
| Parser properties | Deterministic Hypothesis smoke profile with a five-minute bound |
| Packaging | Wheel and source distribution, installed `vexcalibur` and `vexy` entry points |
| OpenVEX | Generated and installed-wheel output through pinned `go-vex` 0.2.8 |
| CSAF | OASIS schema plus all 42 mandatory tests from the `@secvisogram/csaf-validator-lib` version pinned in `tests/integration/csaf-validator/package.json`, on the Node.js version in `.tool-versions`; installed wheel and source distribution checks on Python 3.11 and 3.14 |
| Local evidence | Schema-1 zero-finding and synthetic all-format bundles, generated twice and byte-compared |
| Documentation | Warning-free Sphinx build, published-schema check, rendered accessibility checks, and executable execution-report examples |
| Security | `pip-audit`, base-branch-aware secret scanning, and dedicated CodeQL/dependency-review workflows |

Ordinary non-scheduled CI runs the unprivileged publication contract in
publication-only mode. An untagged candidate gets an ephemeral local `v0.0.0`
tag; a rerun on a released commit uses that commit's single annotated release
tag. The contract uploads the lock-derived inventory, generated VEX documents,
and execution reports as GitHub Actions artifacts retained for 14 days. Its
caller explicitly sets `allow-public-evidence-upload: true`.

The unprivileged contract has no publication credentials. It does not create a
GitHub Release or perform a PyPI OIDC exchange.

During a release, the pinned Action runs one synthetic finding through
CycloneDX, OpenVEX, and CSAF. That check does not depend on the production
review's finding count, so a zero-finding release still exercises every report
format.

The `CI result` job combines all ordinary required results into the status
selected by the protected `main` ruleset. `Analyze Python`, `dependency-review`,
`Scorecard`, and `pre-commit` are separate required checks with strict
up-to-date enforcement. See [Verify GitHub governance](github-governance.md)
for the organization-wide policy and drift checks.

(reproduce-important-gates)=
## Reproduce important gates

Release-recovery tests execute the checked-in workflow shell bodies in a
controlled child process. The harness supplies an explicit environment, puts
fail-closed fake clients first in `PATH`, closes standard input, and stops the
entire process group after 30 seconds. A fake client records rejected commands
in shared state, so masking its exit code with `|| true` still fails the test.

This harness tests trusted repository code. It is not a security sandbox for
arbitrary shell input, and it doesn't require Linux namespace tools. These
test-only constraints don't change Vexcalibur's runtime requirements.

The complete offline suite needs Linux, Bash, Git, GNU Make, `jq`, `uv`, and
the standard GNU commands `awk`, `chmod`, `cmp`, `comm`, `find`, `grep`,
`mkdir`, `mktemp`, `sed`, `sha256sum`, `sort`, `stat`, `tail`, and `wc`. These
are developer and CI prerequisites. Git must support
`git init --initial-branch=main --object-format=sha1`. Installing and running
Vexcalibur does not require these tools.

On macOS or Windows, run the portable repository checks:

```console
uv sync --frozen
uv run --frozen pre-commit run --all-files
uv run --frozen mypy src
```

Required pull-request CI is the sole test and coverage authority for
contributors on these platforms. It also verifies release recovery, POSIX
packaging tools, workflow and shell lint, and the deterministic fuzz smoke
profile. Those gates depend on Linux or GNU shell tools and are not covered by
the portable commands.

From the repository root, refresh `origin/main`, then run the ordinary offline
suite and the complete coverage policy:

```bash
git fetch origin main
uv sync --frozen
make coverage COVERAGE_COMPARE_REF=origin/main
```

To compare with another base that is already present in the local repository,
replace `origin/main` with its exact commit ID.

The command ends with `Changed-line branch coverage` and exits zero when all
three coverage checks pass. It enforces the repository-wide 75% floor first,
then checks each critical file against its own floor. The critical set covers
execution-report parsing and validation, output transactions, and GitHub SBOM
validation. It also covers archive limits, the independent report oracle,
release evidence, and the coverage checker itself.

The final check compares executable lines under `src/vexcalibur` and in the
critical Python helpers under `scripts` with `origin/main`. A line with an
incomplete branch counts as uncovered. Changed comments and other
non-executable lines don't affect the score, but a new monitored module with no
coverage record fails closed. The changed-line floor is 90%.

Coverage ignores `TYPE_CHECKING` and `__main__` guards. Use the
`# coverage: platform-only` marker for an executable path that a required
Windows or macOS job tests but the Linux coverage run can't reach. Link the
passing native-platform test in the pull request. Coverage does not honor
`pragma: no cover`, so code can't use that broader comment to bypass a floor.

Pull-request CI compares the event's exact base and checked-out commits. This
keeps test-side worktree changes from changing the set of lines under review.
The Python 3.14 test log lists uncovered files and line numbers. The checker
reads the local Git repository and `coverage.json`; it doesn't upload coverage
or call an external service. CI keeps `coverage.xml` only as a downloadable
artifact.

`scripts/check_coverage_policy.py` records all three floors.

When a critical file grows, add tests before changing its floor. Lower a floor
only for an unreachable defensive condition, and explain that path in the pull
request.
Run the command above before and after the change so the review shows both the
measured baseline and the proposed margin. Don't raise a floor to 100% unless
every supported platform can reproduce it.

`setuptools-scm` derives the package version from the Git commit and tags, so
the uv cache key includes both. Vexcalibur also asks uv to reinstall the local
package on each sync. This fallback covers linked worktrees and older uv
versions that don't invalidate an editable build when a ref changes.

Execution-report changes have three native gates:

| Environment | Prerequisite | Command | Success signal |
| --- | --- | --- | --- |
| Linux or macOS source checkout | Bash, GNU Make, Python, and `uv sync --frozen` | `scripts/check-execution-report-posix.sh dist` | Native transaction tests pass; the wheel and sdist-derived wheel both generate valid reports |
| Windows source checkout | PowerShell 7.3 or newer, Python, and `uv sync --frozen` | `./scripts/check-execution-report-windows.ps1 -DistributionDirectory dist` | Native fail-closed tests pass; the wheel and sdist-derived wheel both generate valid output without reports |

Build the distributions before running either helper:

```bash
uv build --clear --no-create-gitignore --no-sources
scripts/check-execution-report-posix.sh dist
```

On Windows, use the same distributions:

```powershell
uv build --clear --no-create-gitignore --no-sources
./scripts/check-execution-report-windows.ps1 -DistributionDirectory dist
```

Both helpers own the test inventory and installed-distribution procedure used
by CI and release validation. Release jobs pass the expected package version
and distribution digests to the same helpers.

Run CSAF conformance:

```bash
make csaf-validator-install
make csaf-interop
make installed-csaf-check
```

Run the schema-1 self-evidence conformance gate with one local wheel:

```bash
uv build --clear --no-create-gitignore --no-sources
mapfile -t wheels < <(find dist -maxdepth 1 -type f -name "*.whl" | sort)
test "${#wheels[@]}" -eq 1
export VEXCALIBUR_WHEEL="${wheels[0]}"
make release-evidence-check
```

See [Build and review local release
evidence](build-release-evidence.md) for input review, expected files,
and failure recovery. The full schema-2 graph is intentionally exercised on
hosted pull-request runners because it verifies GitHub artifact IDs and
transport digests. An untagged candidate gets an ephemeral local `v0.0.0` tag;
a rerun on a released commit uses the existing annotated release tag. The
credentialless checkout never pushes, moves, or deletes an existing tag. It
removes an ephemeral local candidate if version verification fails. Its caller
explicitly permits uploads derived from this public repository.

## Scheduled and live checks

The daily scheduled profile runs repository security checks plus tests marked
`live` against public services such as OSV and GitHub. A live failure may mean
an upstream outage, network problem, rate limit, or schema change; it does not
hide the independent dependency and secret results.

A normal manual `CI` run executes the pull-request profile. Set
`run_live_services` to add live tests. Set `run_scheduled_profile` to run only
the scheduled profile.

The separate weekly `Parser fuzzing` workflow runs bounded Atheris campaigns
against synthetic parser inputs with read-only repository permissions. It
uploads reproducers only after a failure and does not call vulnerability or
source-code services. The ordinary matrix excludes tests marked `fuzz`.

Reproduce approved live fixtures with:

```bash
make test-live
```

Do not send a private or customer-derived SBOM to a public provider merely to
reproduce CI.

## Reusable release validation

`.github/workflows/release-validation.yml` accepts an exact commit, tag, and
version. Its ordinary mode runs repository gates before publication jobs. Its
publication-only mode runs just the immutable-asset contract. Both modes
require the caller to consent explicitly to uploading the dependency inventory
and generated evidence.

The release and recovery workflows also require the release-platform
contracts. They rerun the exact commit on Windows and macOS with Python 3.11
and 3.14. The installed CLI matrix runs the exact wheel on every supported
Python version. A separate companion matrix passes each version to the pinned
Action and independently verifies the generated VEX and execution report.
Publication assets are not finalized until those jobs pass. Pull-request CI
does not repeat that matrix inside its unprivileged publication rehearsal
because the parent CI workflow already requires the same native checks.

The Action commit and `actions/setup-python` are the trust basis for interpreter
selection in the companion matrix. Candidate code runs with the job's user
permissions, so a runtime file produced after that code exits would only be a
self-attestation. The release gate does not create or consume one. Instead, the
installed CLI matrix supplies independent interpreter coverage, while the
companion matrix checks the Action integration and verifies candidate output in
a fresh job.

The publication graph has five independent roles:

1. `build` checks out the exact source and verifies or creates the intended
   release tag on that commit without deleting or reassigning any existing tag.
   It hash-syncs the PEP 517 backend, builds offline with the commit-derived
   `SOURCE_DATE_EPOCH`, compares the wheel and sdist package metadata with
   `pyproject.toml`, validates both archives, and exports their exact hashes.
2. `publication-inventory` does not download, install, or execute either
   distribution and does not invoke the Action. It exports strict constraints
   and a normalized SBOM from `uv.lock`, then prepares the reviewed oracle.
3. `direct-vex` has no repository checkout or GitHub permission. It installs
   the hash-bound wheel with the oracle constraints, then emits VEX files and
   their execution reports.
4. `action-vex` also has no checkout or GitHub permission. It runs the companion
   Action at a full commit and requires missing or incorrect wheel hashes to
   fail, including an unhashed source-distribution fallback attempt. A failed
   generation must remove its stale report. Successful generations emit the
   same VEX files and reports as the direct CLI.
5. `publication-assets` runs fresh with `contents: read` and `actions: read`. It
   verifies every producer artifact through GitHub's API and archive digest,
   independently reproduces the lock exports, validates each report's counts
   and document digest, requires direct/Action byte equivalence, runs official
   validators, and creates a fresh flat asset set.

Every distribution-metadata check runs through
`scripts/run-dist-metadata-verifier.sh`. The wrapper uses an isolated
`dist-verify` environment from `uv.lock`, so the verifier never depends on
packages that happen to exist in a runner's system Python or in the environment
that built the artifact.

Each source-distribution matrix cell also uses two environments. The first
hash-syncs the exact PEP 517 tools from the `sdist-build` lock group and builds
the candidate sdist into a wheel with `uv` in offline, no-isolation mode. The
second gives `uv` only the hash-bound derived wheel as an installation
requirement. The runtime lock export supplies constraints, not a list of
packages to preinstall. The wheel metadata must therefore declare every
dependency and console script needed by the installed CLI checks. This also
prevents an index from selecting unreviewed build or runtime versions during
validation.

The canonical release build uses the same backend rule. It hash-syncs the
`sdist-build` group before the build, then disables build isolation and network
access. The release digests therefore bind artifacts produced by the reviewed
backend bytes, not another copy selected from an index during the build.

GitHub archive digests are same-run transport checks. The published schema-2
manifest records stable canonical payload digests so retrying validation for a
tag with the current recovery-contract marker produces identical release
assets.

The reusable outputs bind the exact wheel and source-distribution hashes, the
unique distribution and release-asset artifact names, the release-asset
`SHA256SUMS` digest, and transient artifact archive digests for their immediate
consumers.

## GitHub Release publication

`.github/workflows/release.yml` runs after a push to `main` or a manual
dispatch. Normal mode computes or accepts the next version and repeatedly
requires the target to equal the tip of `main`. Recovery mode accepts an
existing annotated `recovery-tag` whose commit is still an ancestor of `main`
and declares the recovery-contract schema supported by the current workflow.

Release notes are generated, digest-bound, and secret-scanned across separate
runners. Two isolated jobs mint separate short-lived Contents-write App tokens:

- `generate-release-notes` has no checkout. Its token is used only to generate
  new notes or recover them from an existing protected annotated tag. Recovered
  notes cross the same digest and secret-scan boundary before publication.
- the publisher receives a different token only after validation, asset, and
  release-note checks pass. It has no checkout and does not execute repository
  code.

The publisher's bot-authored annotated tag embeds canonical schema-1 JSON with
the exact scanned release notes and their SHA-256. Tag validation binds the ref,
tag object, target commit, bot tagger, payload schema, notes digest, and release
tag. Recovery reconstructs notes from that protected tag and requires an
existing release body to match; it never treats a mutable draft body as the
source of truth.

The publisher accepts only that exact annotated tag and exact draft or immutable
published release state. It never uses asset clobbering. Completed existing
assets must match byte-for-byte and GitHub must identify their uploader as
`vexcalibur-dev-automation[bot]`; only a zero-byte `state=starter` marker in a
draft can be deleted during bounded recovery. Immediately before and after the
immutable transition, server-fetched snapshots bind every asset's ID, name,
size, state, uploader, and empty display label. Publication succeeds only after
GitHub reports the release immutable and the release and every asset pass
bounded verification.

## PyPI publication

`.github/workflows/pypi.yml` starts from a published release event or a manual
recovery tag. It requires an immutable, non-prerelease, automation-bot-authored
release whose first-level bot-authored annotated tag directly targets the
release commit, protects the exact release body, and is still an ancestor of
`main`.

A manual recovery must run from the exact requested tag. The workflow rejects
any mismatch between `github.ref` and its `release-tag` input, preserving the
GitHub environment's `v*` tag policy instead of letting one permitted ref name
authorize another release.

The validation job downloads the release assets, verifies attestations and the
schema-2 contract, independently re-exports the exact lock inventory, and runs
package, installed-wheel, OpenVEX, and CSAF checks. It queries the
version-specific PyPI JSON response and copies only missing distributions into
a fresh directory. Existing filenames must have the exact expected SHA-256 and
package type. Any unexpected file for that PyPI project version also stops the
run, even when the expected wheel and source distribution are present.

Release resolution, asset download/validation, and the immediate pre-OIDC check
each query GitHub independently and require every completed asset's
server-authenticated uploader to be `vexcalibur-dev-automation[bot]` and its
display label to be empty. Resolution and the pre-OIDC boundary also revalidate
the protected tagger, closed notes envelope, digest, and release-body bytes.

Only the final publisher has `id-token: write`. That job contains no checkout,
setup, cache, dependency installation, or repository script. It rechecks the
JSON filename subset, hashes, release identity, tag target, main ancestry, and
asset attestations immediately before the pinned Trusted Publishing action. If
both exact files already exist, a separate unprivileged job records a
successful no-op.

The Trusted Publisher identity is:

| Field | Value |
| --- | --- |
| Project | `vexcalibur` |
| Repository | `vexcalibur-dev/vexcalibur` |
| Workflow | `pypi.yml` |
| Environment | `pypi` |

Versions come from release tags through `setuptools-scm`. Never commit a
literal package version or generated `src/vexcalibur/_version.py`.

## Secret baselines

Pull requests scan tracked files against the base branch's
`.secrets.baseline`. A pull request cannot introduce a secret and suppress it
by editing the baseline in the same change.

```bash
make secrets       # current branch
make secrets-pr    # base-branch comparison
```

Refresh the baseline only in a dedicated, reviewed maintenance change:

```bash
make secrets-baseline
```

Prefer removing a value or adding a narrow inline allowlist for a demonstrated
false positive.

## Triage failures

| Failure | First response |
| --- | --- |
| Dependency audit | Confirm the advisory and upgrade while preserving supported Python versions; document impact if no fix exists |
| Secret scan | Remove or move the value; do not refresh the baseline in the introducing change |
| Installed CLI | Run `make installed-cli-check` and inspect `[project.scripts]` |
| OpenVEX | Distinguish parser/schema drift from a renderer defect; keep the official pin fixed while investigating |
| CSAF | Identify schema, mandatory semantic test, or filename-rule failure; do not weaken another layer to compensate |
| Publication artifact | Treat identity, digest, file-set, or byte mismatch as a supply-chain failure; never bypass it with clobbering |
| Immutable release | Use explicit recovery for the exact tag; do not edit the tag, notes, or completed assets manually |
| PyPI conflict | Stop; an existing filename with a different hash cannot be repaired by retrying |
