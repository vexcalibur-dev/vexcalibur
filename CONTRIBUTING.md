# Contributing

Keep each pull request focused. State any effect on CLI behavior, Python APIs, VEX output, or data-sharing boundaries, and follow the [compatibility policy](docs/reference/compatibility.md).

This file covers the expectations for a pull request. The [contributor
documentation](docs/contributing/index.md) goes deeper on one area each: the
style policy, the fuzzing guide, the CI layout, the governance checks, and the
release runbooks.

## Set up the repository

Install these prerequisites:

- Git.
- GNU Make.
- Python 3.14, the version pinned in `.python-version`. `uv sync --frozen`
  downloads it if your system lacks it. Vexcalibur itself runs on Python 3.11
  through 3.14.
- The `uv`, `actionlint`, and `shellcheck` versions in `.tool-versions`.

The complete `make check` gate also needs the Linux host tools listed in
[Reproduce important gates](docs/contributing/ci.md#reproduce-important-gates).
On macOS or Windows, follow the portable procedure in that section. Required
pull-request CI is the authoritative result for the Linux-only recovery,
workflow-shell, and fuzz gates.

OpenVEX renderer changes also need Go 1.25.8. The version and the `go-vex` 0.2.8 dependency are recorded in `tests/integration/openvex-go/go.mod`. Other Python and documentation work does not require Go locally.

CSAF renderer, golden, or conformance changes also need Node.js and npm. The
exact Node.js version is in `.tool-versions`; the validator version and integrity
are pinned under `tests/integration/csaf-validator/`. Python-only and
documentation work does not require Node.js locally unless it changes a tested
CSAF example.

Activate the pinned tools with `mise`, `asdf`, or an equivalent version manager. Then install the locked dependencies:

```bash
uv sync --frozen
```

The [quickstart](docs/tutorials/quickstart.md) walks through local generation
using the repository's sample SBOM and findings. Dependency installation may
contact the package index; the offline generation example does not contact a
vulnerability service.

On Linux, run the local quality gate before opening a pull request:

```bash
make check
```

Maintainers changing GitHub, release, environment, or security settings must
also run the read-only live policy check described in [Verify GitHub
governance](docs/contributing/github-governance.md):

```bash
make governance-check
```

CI also checks formatting. It enforces aggregate, critical-file, and
changed-line branch coverage. On Linux, refresh the base and run the same
policies from the repository root:

```bash
git fetch origin main
uv run --frozen ruff format --check src tests scripts/*.py docs/conf.py docs/examples/*.py
make coverage COVERAGE_COMPARE_REF=origin/main
make fuzz-smoke
```

Run live compatibility tests only when the test data may be sent to the covered public services:

```bash
make test-live
```

Run the bounded Atheris campaign after changing an untrusted parser or source
boundary. Atheris requires CPython 3.12–3.14 on Linux x86-64:

```bash
make fuzz-coverage
```

The [fuzzing guide](docs/contributing/fuzzing.md) defines target scope, resource
limits, corpus rules, and crash triage. Never add private SBOMs, credentials,
or embargoed findings to a corpus.

Run the pinned official OpenVEX parser after changing that renderer or its goldens:

```bash
make openvex-interop
```

Install and run the pinned CSAF mandatory-test suite after changing its
renderer, schema, goldens, or runnable example:

```bash
make csaf-validator-install
make csaf-interop
make installed-csaf-check
```

The first command uses the committed npm lockfile and
`npm ci --ignore-scripts`. The other commands check committed and
installed-wheel output with the same validator.

Changes to `uv.lock`, self-release evidence, format renderers, or the evidence
scripts must also exercise the installed-wheel evidence fixture:

```bash
uv build --clear --no-create-gitignore --no-sources
mapfile -t wheels < <(find dist -maxdepth 1 -type f -name "*.whl" | sort)
test "${#wheels[@]}" -eq 1
export VEXCALIBUR_WHEEL="${wheels[0]}"
make release-evidence-check
```

Use the exact wheel-selection and review procedure in [Build and review local
release evidence](docs/contributing/build-release-evidence.md). Never convert an
empty result into `not_affected` or add non-public advisory data to the checked
inputs.

Build the manual after changing documentation, CLI behavior, package metadata, or a public Python API:

```bash
uv sync --frozen --extra docs
make docs
```

Run the installed-wheel CLI check after changing generation output,
execution-report transactions, entry points, or packaging:

```bash
make installed-cli-check
```

## Follow the project conventions

The enforceable Python rules live in [docs/contributing/python-style.md](docs/contributing/python-style.md). The vendored Google guide is background material; `pyproject.toml` and the project policy win when they differ.

Package versions come from Git tags through `setuptools-scm`. Do not put a release version in `pyproject.toml` or package source. A build may create `src/vexcalibur/_version.py`; leave that generated file uncommitted.

Use `vMAJOR.MINOR.PATCH` release tags. The automated release and PyPI workflows validate the exact release commit and its built metadata. Maintainers should follow the [PyPI publishing runbook](docs/contributing/publish-to-pypi.md).

## Prepare the pull request

Include:

- the problem and the chosen solution.
- tests for changed behavior.
- the commands you ran.
- compatibility notes for public surface changes.
- security notes when the change affects VEX output, package URLs, provider access, tokens, or CI permissions.

Report vulnerabilities through the private channel in [SECURITY.md](SECURITY.md), not in a pull request or public issue.

## Questions and community guidelines

Use the [issue forms](https://github.com/vexcalibur-dev/vexcalibur/issues) for questions, bugs, and feature requests. The organization [support policy](https://github.com/vexcalibur-dev/.github/blob/main/SUPPORT.md) explains which public route to use, and the [code of conduct](https://github.com/vexcalibur-dev/.github/blob/main/CODE_OF_CONDUCT.md) applies to project spaces.
