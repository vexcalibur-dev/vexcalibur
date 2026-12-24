# Publish Vexcalibur to GitHub and PyPI

Use the automated release workflows. Never upload Vexcalibur with a local PyPI
password, API token, `twine upload`, or a hand-built distribution.

The release path publishes one checked set of bytes:

```text
clean main commit
  -> isolated validation and one build
  -> immutable GitHub Release with schema-2 evidence
  -> exact GitHub-hosted wheel and sdist
  -> PyPI Trusted Publishing
```

## Check release configuration

Use a recent GitHub CLI that provides `gh release verify` and
`gh release verify-asset`. Authenticate as an organization owner or repository
administrator who can read rulesets, security settings, environments,
repository variables and secrets, the App installation, and organization
Actions policy. From the repository root, require every command to succeed:

```bash
REPOSITORY=vexcalibur-dev/vexcalibur

gh auth status --active --hostname github.com
make governance-check
gh variable get AUTOMATION_CLIENT_ID --repo "$REPOSITORY" >/dev/null
test "$(
  gh secret list --repo "$REPOSITORY" --json name \
    --jq 'map(select(.name == "AUTOMATION_SECRET")) | length'
)" -eq 1
test "$(
  gh secret list --repo "$REPOSITORY" --env pypi --json name --jq length
)" -eq 0
```

`make governance-check` must exit `0`, not the inaccessible-endpoint status
`2`. It verifies the live GitHub App scope and installation, owner-enforced
immutable releases, the `pypi` environment, and its single `v*` tag policy. The
remaining commands prove that the workflow's App variable and secret names are
present and that the environment contains no stored publishing secret. They do
not reveal the App private key.

PyPI does not expose the Trusted Publisher configuration through this
repository's governance check. Sign in to PyPI as a project owner and inspect
the `vexcalibur` project's Publishing settings. Require exactly this publisher:

| Field | Required value |
| --- | --- |
| Owner | `vexcalibur-dev` |
| Repository | `vexcalibur` |
| Workflow | `pypi.yml` |
| Environment | `pypi` |

Also use the project's Collaborators settings to confirm that the release
operator can yank a bad version. Record the successful GitHub command output
and the manual PyPI review in the release issue or checklist.

The `pypi` environment's tag policy is a deployment restriction, but it has no
required reviewer. Anyone allowed to dispatch the release workflows should be
treated as a release operator.

After it verifies the downloaded assets and scanned release notes, the
publisher creates a repository-scoped GitHub App token with Administration-read
and Contents-write permission. It uses that token to check the immutable-release
policy before creating a tag or release. A false policy, unreadable endpoint,
malformed response, or other request failure stops publication. The publisher
checks the policy again immediately before it publishes the draft. It also
requires GitHub to report `immutable: true` and verify the release plus every
asset after publication.

The installed App must grant both requested permissions; GitHub adds
Metadata-read automatically. If you add Administration-read to an existing App,
an organization owner may need to approve the new permission before the
installation can issue the publisher token. Run `make governance-check` after
that approval. The check also requires Pull-requests-write, which the Action
repository uses and this publisher doesn't request.

## Prepare the release commit

Start from current `main` with no local changes:

```bash
git fetch origin main --tags
git switch main
git pull --ff-only origin main
git status --short
test -z "$(git status --porcelain)"
```

Run the repository gates on Linux with the host tools listed in {ref}`Reproduce
important gates <reproduce-important-gates>`. If you prepare the release from
macOS or Windows, confirm that required CI passed for the exact release commit;
don't treat skipped Linux checks as completed.

```bash
uv lock --check
uv sync --frozen --extra docs
uv run --frozen ruff format --check src tests scripts/*.py docs/conf.py docs/examples/*.py
uv run --frozen ruff check src tests scripts/*.py docs/conf.py docs/examples/*.py
uv run --frozen mypy src
make workflow-lint
make coverage COVERAGE_COMPARE_REF=origin/main
make fuzz-smoke
make docs
uv run --frozen pip-audit --cache-dir /tmp/vexcalibur-pip-audit-cache
make secrets
```

Validate the reviewed self-evidence inputs and local conformance bundle by
following [Build and review local release evidence](build-release-evidence.md).

Preview automatic version selection:

```bash
scripts/next-release-tag.sh
```

Automatic selection examines commits after the latest release and chooses the
highest applicable change:

| Commit message | Version effect |
| --- | --- |
| `BREAKING CHANGE:`, `BREAKING-CHANGE:`, or a `!` marker | Major |
| `feat:` | Minor |
| `fix:`, `perf:`, `refactor:`, `deps:`, `revert:`, `build(deps):`, or `chore(deps):` | Patch |
| `docs:`, `test:`, `ci:`, `build(deps-dev):`, or ordinary `chore:` | No release by itself |
| Head commit containing `[skip release]` or `[release skip]` | Skip |

An explicit version must be `MAJOR.MINOR.PATCH`, with no leading zeros and no
component above `999999`. It must be higher than the latest release.
If `HEAD` already has a release tag, don't provide a new version. An automatic
rerun can recreate a missing release from that tag, while recovery handles an
interrupted release. The resolver rejects a second release tag on the same
commit.

### Promote an already released candidate

If the candidate commit already has a release tag, prepare a distinct commit
through the normal pull-request process before choosing a new version. Include
the reviewed release-preparation work, such as documentation corrections. Do
not remove the existing tag or commit a version number to create the next one.

Include `[skip release]` in the squash commit message so the merge does not
automatically publish another patch release. A `docs:` title alone is not
enough: version selection also reads the commit body and earlier unreleased
commits. The skip marker affects automatic selection, not an explicit version.
After merging,
wait for its checks and the automatic `Release` workflow to finish. That
workflow should skip publication. Fetch the merged commit and check its tags:

```bash
git fetch origin main --tags
RELEASE_SHA="$(git rev-parse origin/main)"
git tag --points-at "$RELEASE_SHA" --list 'v[0-9]*'
```

The tag-list command must print nothing. If it names a release tag, stop: that
commit cannot receive a second release version. Otherwise, replace the
placeholder below with the approved `MAJOR.MINOR.PATCH` version, without a `v`
prefix, and dispatch from `main`:

```bash
RELEASE_VERSION=REPLACE_WITH_APPROVED_VERSION
gh workflow run release.yml --repo vexcalibur-dev/vexcalibur \
  --ref main -f version="$RELEASE_VERSION" -f expected-sha="$RELEASE_SHA"
```

The workflow rejects a dispatch if `main` advanced beyond `RELEASE_SHA` before
the run started. Reassess the new commit before approving another dispatch;
don't replace the expected SHA merely to make the check pass.

Omitting `recovery-tag` selects normal mode. A successful command means GitHub
accepted the dispatch, not that publication finished. Inspect the queued
`Release` run and require it to pass. The workflow builds and validates new
distributions for that version; it does not rename the candidate's existing
artifacts.

## Start a normal release

Push the release commit to `main`. The `Release` workflow normally starts from
that push. You may also dispatch it manually:

- leave `version` empty to use Conventional Commit selection
- set `version` to an explicit `MAJOR.MINOR.PATCH`
- leave `recovery-tag` empty

`version` and `recovery-tag` are mutually exclusive.

Normal mode repeatedly requires the validated commit to equal the current tip
of `main`. If `main` advances, the run stops. A draft created before that race
is left intact for explicit recovery.

The workflow builds the wheel and source distribution once, creates the
candidate-free inventory, generates VEX independently with the installed wheel
and full-commit-pinned companion Action, validates an execution report for each
document, and finalizes a flat schema-2 asset set on a fresh runner. Release
notes cross a separate digest and secret-scan boundary.

Only after all proposed bytes are verified does the final job mint a short-lived
App token. It creates an annotated bot-authored tag whose canonical JSON message
binds the exact scanned release notes and their SHA-256, then creates the exact
draft. It reconciles assets without clobbering, requires GitHub to identify
every completed asset's uploader as `vexcalibur-dev-automation[bot]`, downloads
every asset for a byte comparison, and publishes. The run succeeds only after
the release becomes immutable and the release and every asset pass bounded
attestation verification.

Do not create or edit the tag or release manually while this workflow runs.

## Recover an interrupted GitHub Release

Use recovery only for an existing annotated release tag created by the
automation contract. The dispatch itself must run from `main`; the workflow's
resolver rejects every other Git ref.

Run this Bash procedure from the repository root with a recent authenticated
GitHub CLI. It updates your local `main` branch, so move unfinished work to
another worktree before you begin.

```bash
set -euo pipefail

RELEASE_TAG=REPLACE_WITH_RELEASE_TAG

if [[ ! "$RELEASE_TAG" =~ ^v(0|[1-9][0-9]{0,5})\.(0|[1-9][0-9]{0,5})\.(0|[1-9][0-9]{0,5})$ ]]; then
  printf 'Release tag must look like v1.2.3 without leading zeros.\n' >&2
  exit 1
fi

gh auth status --active --hostname github.com

if ! WORKTREE_STATUS="$(git status --porcelain)"; then
  printf 'Could not inspect the worktree before recovery.\n' >&2
  exit 1
fi
if [[ -n "$WORKTREE_STATUS" ]]; then
  printf 'Recovery requires a clean worktree.\n' >&2
  exit 1
fi
git switch main
git pull --ff-only origin main
if ! WORKTREE_STATUS="$(git status --porcelain)"; then
  printf 'Could not inspect the worktree after updating main.\n' >&2
  exit 1
fi
if [[ -n "$WORKTREE_STATUS" ]]; then
  printf 'Recovery requires a clean worktree after updating main.\n' >&2
  exit 1
fi

RECOVERY_REF="refs/vexcalibur-recovery/${RELEASE_TAG}"
cleanup_recovery_ref() {
  git update-ref -d "$RECOVERY_REF" 2>/dev/null || true
}
trap cleanup_recovery_ref EXIT

git fetch --force --no-tags origin \
  "refs/tags/${RELEASE_TAG}:${RECOVERY_REF}"
if [[ "$(git cat-file -t "$RECOVERY_REF")" != "tag" ]] ||
  [[ "$(git cat-file -p "$RECOVERY_REF" | sed -n '2s/^type //p')" != "commit" ]]; then
  printf 'Recovery requires an annotated tag that directly names a commit.\n' >&2
  exit 1
fi

RELEASE_SHA="$(git rev-parse --verify "${RECOVERY_REF}^{commit}")"
MAIN_SHA="$(git rev-parse --verify origin/main)"
if ! git merge-base --is-ancestor "$RELEASE_SHA" "$MAIN_SHA"; then
  printf '%s is not contained in current main.\n' "$RELEASE_TAG" >&2
  exit 1
fi

python3 -I scripts/check-recovery-contract.py --ref "$RELEASE_SHA"

read -r -p "Type ${RELEASE_TAG} to dispatch immutable release recovery: " CONFIRM_TAG
if [[ "$CONFIRM_TAG" != "$RELEASE_TAG" ]]; then
  printf 'Confirmation did not match; recovery was not dispatched.\n' >&2
  exit 1
fi

gh workflow run release.yml \
  --repo vexcalibur-dev/vexcalibur \
  --ref main \
  -f recovery-tag="$RELEASE_TAG"
```

The final command exits after GitHub accepts the dispatch; it does not wait for
recovery to finish. Leave `version` empty, open the queued run, and inspect every
reconciliation message. GitHub Release recovery deliberately uses `--ref main`;
the later PyPI recovery dispatch uses the exact release tag as both `--ref` and
`release-tag`.

The tag must directly annotate a commit that is still an ancestor of current
`main`; it need not remain the tip. Its commit must also contain
`release-evidence/recovery-contract.json` with the schema supported by the
current workflow. Tags from before that marker cannot use automated recovery
because their build and asset contracts differ. They remain immutable.

Validation regenerates the complete asset set deterministically. Existing draft
assets must have the same names and bytes. The workflow may delete and retry
only a zero-byte GitHub `state=starter` upload marker. It never replaces a
completed asset.

Recovery does not trust the mutable draft body. It validates the protected tag
ref, annotated object, target commit, automation-bot tagger, closed-world
release-note payload, and notes SHA-256. It reconstructs the notes from that tag,
runs the digest and secret-scan boundary again, and requires any existing draft
or release body to match those exact bytes. Do not edit either the tag or draft
body to repair a mismatch.

GitHub's REST release-by-tag endpoint omits drafts. The workflow therefore uses
the GraphQL `release(tagName:)` lookup, then reads the exact release by its
numeric ID. A null lookup permits draft creation; a malformed response stops
recovery.

Immediately before publication, the workflow reads every page of GitHub
Release metadata and compares `MAJOR.MINOR.PATCH` numerically. Publishing the
newest version makes that version latest. Recovering an older version
sets `make_latest: "false"` on the immutable publication request, so an already
published newer version remains latest. A missing or malformed metadata response
stops recovery.

After publication, the workflow reads GitHub's latest-release projection. It
must name the recovered tag when the recovery is newest. For an older recovery,
it must name a numerically newer tag. This check also runs for an already
immutable release, so a retry verifies the current projection without changing
the tag or assets.

If the exact release is already published and immutable, recovery is
idempotent: it reconstructs and rechecks the protected notes, verifies every
asset, and repeats the immutable/attestation checks.

Stop and investigate if the existing tag, author, target, title, notes, asset
set, or any completed asset differs. The workflow intentionally offers no
force or clobber recovery path.

### Check and correct the latest designation

Use an authenticated GitHub CLI to inspect the current designation and list all
published, non-prerelease versions:

```bash
gh api repos/vexcalibur-dev/vexcalibur/releases/latest --jq .tag_name
gh api --paginate 'repos/vexcalibur-dev/vexcalibur/releases?per_page=100' \
  --jq '.[] | select(.draft == false and .prerelease == false) | .tag_name'
```

The first command should name the numerically highest published version. Don't
use publication time or string sorting to choose it: `v1.2.10` is newer than
`v1.2.9`.

If the designation is wrong, set `LATEST_TAG` to that highest version and inspect
its metadata before making a change. Stop if `draft` or `prerelease` is true,
`immutable` is not true, or the release verification fails:

```bash
LATEST_TAG=REPLACE_WITH_HIGHEST_PUBLISHED_TAG
gh api "repos/vexcalibur-dev/vexcalibur/releases/tags/${LATEST_TAG}" \
  --jq '{tag_name, draft, prerelease, immutable}'
gh release verify "$LATEST_TAG" --repo vexcalibur-dev/vexcalibur
```

With repository Contents write permission, correct only the latest designation:

```bash
gh release edit "$LATEST_TAG" --repo vexcalibur-dev/vexcalibur --latest
gh api repos/vexcalibur-dev/vexcalibur/releases/latest --jq .tag_name
```

The final command must print `LATEST_TAG`'s value. This changes release metadata,
not the tag, protected notes, or asset bytes. Do not delete or recreate a tag or
release to repair this designation.

## Let PyPI publish the exact release bytes

Publishing the immutable GitHub Release triggers `.github/workflows/pypi.yml`.
That workflow accepts only an automation-bot-authored, published,
non-prerelease, immutable release whose first-level annotated tag is authored by
the automation bot, directly targets a commit that remains an ancestor of
`main`, and protects the exact release body through its notes payload.

It downloads all schema-2 assets and verifies:

- GitHub release and per-asset attestations, with bounded retries
- the closed-world manifest and `SHA256SUMS` contract
- the exact lock-derived constraints and normalized SBOM
- wheel and source-distribution names, metadata, version, source identity, and
  archive safety
- installed-wheel behavior
- execution-report provenance, counts, size, and document digests
- CycloneDX, official OpenVEX, and strict CSAF validation
- exact hashes already present on PyPI

Release resolution, asset validation, and the immediate pre-OIDC check each
query GitHub independently and require every asset to be in the completed state
with server-authenticated uploader `vexcalibur-dev-automation[bot]` and no
display label. Resolve and pre-OIDC checks also repeat the protected-tag schema,
tagger, digest, and release-body comparison.

The workflow never rebuilds. Its selector creates a fresh directory containing
only release distributions absent from PyPI. Existing files must have the exact
expected SHA-256 and package type. A conflicting expected filename or any
unexpected extra file for that PyPI version stops the run.

The OIDC-bearing publish job has no repository checkout, setup action, package
installation, cache, or repository script. It receives only that filename
subset, checks the compact JSON filename contract and every digest again,
re-resolves the immutable release, then invokes the pinned PyPI publisher.

If the GitHub release event was missed or a PyPI upload stopped after one file,
dispatch `PyPI` from the exact release tag and supply the same tag as input:

```bash
RELEASE_TAG=REPLACE_WITH_RELEASE_TAG
if [[ ! "$RELEASE_TAG" =~ ^v(0|[1-9][0-9]{0,5})\.(0|[1-9][0-9]{0,5})\.(0|[1-9][0-9]{0,5})$ ]]; then
  echo "Set RELEASE_TAG to the exact interrupted release tag." >&2
  exit 2
fi
read -r -p "Type $RELEASE_TAG to confirm the recovery target: " CONFIRMED_TAG
[[ "$CONFIRMED_TAG" == "$RELEASE_TAG" ]] || exit 2

gh workflow run pypi.yml \
  --repo vexcalibur-dev/vexcalibur \
  --ref "$RELEASE_TAG" \
  -f release-tag="$RELEASE_TAG"
```

The workflow rejects a dispatch whose Git ref and `release-tag` differ. This
binding is also what satisfies the `pypi` environment's `v*` tag deployment
policy. Publishing both files already present at the expected hashes is a
successful no-op.

## Verify the release

Run this from a Vexcalibur checkout after both workflows succeed. It requires a
recent authenticated GitHub CLI, Git with the release tag available, GNU
`sha256sum`, `jq`, uv, and Python 3. The temporary directories must be new so
stale files cannot satisfy a check:

```bash
set -euo pipefail

RELEASE_TAG=REPLACE_WITH_RELEASE_TAG
if [[ ! "$RELEASE_TAG" =~ ^v(0|[1-9][0-9]{0,5})\.(0|[1-9][0-9]{0,5})\.(0|[1-9][0-9]{0,5})$ ]]; then
  echo "Set RELEASE_TAG to the exact release produced by the workflow." >&2
  exit 2
fi
read -r -p "Type $RELEASE_TAG to confirm the verification target: " CONFIRMED_TAG
[[ "$CONFIRMED_TAG" == "$RELEASE_TAG" ]] || exit 2

RELEASE_VERSION=${RELEASE_TAG#v}
REPOSITORY=vexcalibur-dev/vexcalibur
RELEASE_ASSETS="$(mktemp -d)"
PYPI_ASSETS="$(mktemp -d)"
INSTALL_ENV="$(mktemp -d)"
VERIFICATION_METADATA="$(mktemp -d)"
export RELEASE_TAG RELEASE_VERSION RELEASE_ASSETS PYPI_ASSETS

gh auth status --active --hostname github.com
git fetch origin "refs/tags/$RELEASE_TAG:refs/tags/$RELEASE_TAG"
RELEASE_SHA="$(git rev-parse --verify "$RELEASE_TAG^{commit}")"
RELEASE_RECORD="$VERIFICATION_METADATA/release.json"
gh api "repos/$REPOSITORY/releases/tags/$RELEASE_TAG" > "$RELEASE_RECORD"
RELEASE_ID="$(jq --raw-output --exit-status .id "$RELEASE_RECORD")"

AUTOMATION_APP_SLUG=vexcalibur-dev-automation
BOT_LOGIN="${AUTOMATION_APP_SLUG}[bot]"
BOT_ID="$(gh api "/users/${AUTOMATION_APP_SLUG}%5Bbot%5D" --jq .id)"
BOT_EMAIL="${BOT_ID}+${BOT_LOGIN}@users.noreply.github.com"
TAG_REF="$VERIFICATION_METADATA/tag-ref.json"
TAG_OBJECT="$VERIFICATION_METADATA/tag-object.json"
PROTECTED_NOTES="$VERIFICATION_METADATA/protected-release-notes.md"
RELEASE_BODY="$VERIFICATION_METADATA/release-body.md"

jq --exit-status \
  --arg tag "$RELEASE_TAG" \
  --arg sha "$RELEASE_SHA" \
  --arg author "$BOT_LOGIN" \
  '.tag_name == $tag and .target_commitish == $sha and .name == $tag and
   .draft == false and .prerelease == false and .immutable == true and
   .author.login == $author and (.body | type == "string")' \
  "$RELEASE_RECORD"

gh api "repos/$REPOSITORY/git/ref/tags/$RELEASE_TAG" > "$TAG_REF"
TAG_OBJECT_SHA="$(
  jq --raw-output --exit-status --arg ref "refs/tags/$RELEASE_TAG" \
    'select(.ref == $ref and .object.type == "tag" and
            (.object.sha | test("^[0-9a-f]{40}$"))) | .object.sha' \
    "$TAG_REF"
)"
gh api "repos/$REPOSITORY/git/tags/$TAG_OBJECT_SHA" > "$TAG_OBJECT"
has_exact_tag_schema_version() {
  local tag_path="$1"
  python3 -I - "$tag_path" <<'PY'
import json
import sys

with open(sys.argv[1], encoding="utf-8") as stream:
    tag = json.load(stream)
message = json.loads(tag["message"])
raise SystemExit(
    not (
        type(message.get("schema_version")) is int
        and message["schema_version"] == 1
    )
)
PY
}
has_exact_tag_schema_version "$TAG_OBJECT"
jq --exit-status \
  --arg tag "$RELEASE_TAG" \
  --arg sha "$RELEASE_SHA" \
  --arg name "$BOT_LOGIN" \
  --arg email "$BOT_EMAIL" \
  '(.message | fromjson) as $message |
   .tag == $tag and .object.type == "commit" and .object.sha == $sha and
   .tagger.name == $name and .tagger.email == $email and
   ($message | type == "object") and
   ($message | keys) ==
     ["release_notes", "release_notes_sha256", "schema_version", "tag"] and
   $message.schema_version == 1 and $message.tag == $tag and
   ($message.release_notes | type == "string") and
   ($message.release_notes_sha256 | type == "string" and
    test("^[0-9a-f]{64}$"))' \
  "$TAG_OBJECT"
jq --join-output '.message | fromjson | .release_notes' \
  "$TAG_OBJECT" > "$PROTECTED_NOTES"
NOTES_SHA256="$(
  jq --raw-output '.message | fromjson | .release_notes_sha256' "$TAG_OBJECT"
)"
test "$(sha256sum "$PROTECTED_NOTES" | awk '{print $1}')" = "$NOTES_SHA256"
jq --join-output '.body' "$RELEASE_RECORD" > "$RELEASE_BODY"
cmp --silent "$PROTECTED_NOTES" "$RELEASE_BODY"

gh api --paginate \
  "repos/$REPOSITORY/releases/$RELEASE_ID/assets?per_page=100" \
  --jq '.[]' | jq -s -e \
    --arg uploader 'vexcalibur-dev-automation[bot]' \
    'length > 0 and
     ([.[].name] | length == (unique | length)) and
     all(.[]; (.id | type == "number") and .id > 0 and
              (.size | type == "number") and .size > 0 and
              .state == "uploaded" and .uploader.login == $uploader and
              (.label == null or .label == ""))'

gh release verify "$RELEASE_TAG" --repo "$REPOSITORY"
gh release download "$RELEASE_TAG" \
  --repo "$REPOSITORY" \
  --dir "$RELEASE_ASSETS"
while IFS= read -r -d '' asset; do
  gh release verify-asset "$RELEASE_TAG" "$asset" --repo "$REPOSITORY"
done < <(find "$RELEASE_ASSETS" -maxdepth 1 -type f -print0)
(
  cd "$RELEASE_ASSETS"
  sha256sum --check --strict SHA256SUMS
)

uv run --frozen python scripts/release_evidence.py verify-publication \
  --bundle-dir "$RELEASE_ASSETS" \
  --release-tag "$RELEASE_TAG" \
  --release-sha "$RELEASE_SHA"
```

Fetch both distributions from PyPI's public JSON API. This uses neither pip
configuration nor a package cache. It requires the public version to contain
exactly the wheel and source distribution named by the schema-2 manifest, checks
PyPI's recorded digest, and compares the downloaded bytes with the GitHub
Release assets:

```bash
python - <<'PY'
import hashlib
import json
import os
from pathlib import Path
from urllib.request import Request, urlopen

version = os.environ["RELEASE_VERSION"]
release_dir = Path(os.environ["RELEASE_ASSETS"])
pypi_dir = Path(os.environ["PYPI_ASSETS"])
manifest = json.loads((release_dir / "manifest.json").read_text())
expected_names = {
    manifest["generator"]["wheel_filename"],
    manifest["generator"]["sdist_filename"],
}

request = Request(
    f"https://pypi.org/pypi/vexcalibur/{version}/json",
    headers={"Accept": "application/json"},
)
with urlopen(request, timeout=30) as response:
    release = json.load(response)
records = release["urls"]
files = {record["filename"]: record for record in records}
assert len(files) == len(records), "PyPI returned duplicate filenames"
assert set(files) == expected_names, (set(files), expected_names)

for name in sorted(expected_names):
    record = files[name]
    with urlopen(record["url"], timeout=60) as response:
        payload = response.read()
    digest = hashlib.sha256(payload).hexdigest()
    assert digest == record["digests"]["sha256"], name
    assert payload == (release_dir / name).read_bytes(), name
    (pypi_dir / name).write_bytes(payload)
    print(f"verified identical PyPI and GitHub bytes: {name} ({digest})")
PY
```

Finally, install the exact public wheel in a fresh environment. `--isolated`
ignores pip configuration and environment variables, `--no-cache-dir` prevents
cache reuse, and the explicit index excludes a private package source:

```bash
python -m venv "$INSTALL_ENV"
"$INSTALL_ENV/bin/python" -m pip install \
  --isolated \
  --no-cache-dir \
  --index-url https://pypi.org/simple \
  --only-binary=:all: \
  "vexcalibur==$RELEASE_VERSION"
"$INSTALL_ENV/bin/python" - "$RELEASE_VERSION" <<'PY'
import importlib.metadata
import sys

import vexcalibur

expected = sys.argv[1]
installed = importlib.metadata.version("vexcalibur")
assert installed == expected, (installed, expected)
assert vexcalibur.__version__ == expected, (vexcalibur.__version__, expected)
print(f"verified installed PyPI version: {installed}")
PY
```

Inspect the published schema-2 manifest before announcing the release. Remove
the four fresh temporary directories after retaining any verification record
required by the release issue.

## Respond to a bad release

Immutable GitHub Releases cannot be edited in place. PyPI files also must not be
replaced.

1. Yank the affected version from the PyPI project management page and record a
   useful reason. Open the public [Vexcalibur project page on
   PyPI](https://pypi.org/project/vexcalibur/), select the affected version from
   its release history, and confirm that the version is visibly marked as yanked
   and displays that reason. Also require every file in the version-specific
   JSON response to report `yanked: true`:

   ```bash
   RELEASE_TAG=REPLACE_WITH_RELEASE_TAG
   if [[ ! "$RELEASE_TAG" =~ ^v(0|[1-9][0-9]{0,5})\.(0|[1-9][0-9]{0,5})\.(0|[1-9][0-9]{0,5})$ ]]; then
     echo "Set RELEASE_TAG to the exact release being investigated." >&2
     exit 2
   fi
   read -r -p "Type $RELEASE_TAG to confirm the incident target: " CONFIRMED_TAG
   [[ "$CONFIRMED_TAG" == "$RELEASE_TAG" ]] || exit 2
   RELEASE_VERSION=${RELEASE_TAG#v}

   python - "$RELEASE_VERSION" <<'PY'
   import json
   import sys
   from urllib.request import urlopen

   with urlopen(
       f"https://pypi.org/pypi/vexcalibur/{sys.argv[1]}/json", timeout=30
   ) as response:
       files = json.load(response)["urls"]
   assert files, "PyPI returned no release files"
   assert all(record["yanked"] is True for record in files), files
   print(f"verified {len(files)} yanked PyPI files for {sys.argv[1]}")
   PY
   ```
2. Publish a security advisory or issue when appropriate.
3. Fix the defect on `main`.
4. Publish a higher version through the same automated path.

A yank preserves the audit record while steering normal dependency resolution
away from the bad version.
