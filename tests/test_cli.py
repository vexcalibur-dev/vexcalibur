import json
import os
import shlex
from pathlib import Path

import pytest
from packageurl import PackageURL
from rich.text import Text
from typer.testing import CliRunner

import vexcalibur.csaf as csaf_module
import vexcalibur.generate as generate_module
import vexcalibur.generate_command as generate_command
import vexcalibur.spdx3 as spdx3_module
from vexcalibur import cli
from vexcalibur.compat import vexy
from vexcalibur.domain import ComponentIdentity, VulnerabilitySourceInputError
from vexcalibur.generation_result import GenerationResult
from vexcalibur.source_options import GenerateSourceOptions
from vexcalibur.sources.osv import (
    OsvClientError,
    OsvPackageQuery,
    OsvQueryResult,
    OsvSource,
    OsvVulnerabilitySummary,
)
from vexcalibur.vex import parse_timestamp

runner = CliRunner()
FIXTURE_ROOT = Path(__file__).parent / "fixtures" / "sbom"
FINDINGS_ROOT = Path(__file__).parent / "fixtures" / "findings"
GOLDEN_ROOT = Path(__file__).parent / "golden"
DOCS_ROOT = Path(__file__).parent.parent / "docs"

# The how-to guides address readers who installed a release, so their examples
# name input files the reader supplies. Map those names onto the fixtures that
# make the documented assertions hold.
DOCUMENTED_INPUT_PATHS = {
    "sbom.json": str(FIXTURE_ROOT / "cyclonedx-json-simple.json"),
    "sbom.spdx3.json": str(FIXTURE_ROOT / "spdx3-json-simple.json"),
    "sbom.spdx2.json": str(FIXTURE_ROOT / "spdx2-json-simple.json"),
    "sbom.xml": str(FIXTURE_ROOT / "cyclonedx-xml-1.5-simple.xml"),
    "findings.json": str(FINDINGS_ROOT / "all-analysis-states.json"),
}


def test_generate_source_options_preserves_four_argument_construction() -> None:
    options = GenerateSourceOptions(None, False, None, False)

    assert options.osv_source_name is None
    assert options.osv_source_url is None


def test_query_osv_prints_vulnerability_ids(monkeypatch) -> None:
    captured_purls: list[str] = []
    captured_base_urls: list[str] = []

    class FakeOsvClient:
        def __init__(self, *, base_url: str) -> None:
            captured_base_urls.append(base_url)

        def query_batch(self, purls: list[PackageURL]) -> list[OsvQueryResult]:
            captured_purls.extend(purl.to_string() for purl in purls)
            return [
                OsvQueryResult(
                    purl="pkg:pypi/example@1.0.0",
                    vulnerabilities=(OsvVulnerabilitySummary(id="GHSA-test-0001"),),
                ),
                OsvQueryResult(
                    purl="pkg:npm/example@2.0.0",
                    vulnerabilities=(),
                ),
            ]

    monkeypatch.setattr("vexcalibur.sources.osv.OsvClient", FakeOsvClient)

    result = runner.invoke(
        cli.app,
        [
            "query-osv",
            "pkg:pypi/example@1.0.0",
            "pkg:npm/example@2.0.0",
            "--allow-public-osv",
        ],
    )

    assert result.exit_code == 0
    assert captured_base_urls == ["https://api.osv.dev"]
    assert captured_purls == [
        "pkg:pypi/example@1.0.0",
        "pkg:npm/example@2.0.0",
    ]
    assert "pkg:pypi/example@1.0.0: GHSA-test-0001" in result.output
    assert "pkg:npm/example@2.0.0: no vulnerabilities found" in result.output


def test_query_osv_prints_server_controlled_ids_without_rich_markup(monkeypatch) -> None:
    class FakeOsvClient:
        def __init__(self, *, base_url: str) -> None:
            pass

        def query_batch(self, purls: list[PackageURL]) -> list[OsvQueryResult]:
            return [
                OsvQueryResult(
                    purl="pkg:pypi/example@1.0.0",
                    vulnerabilities=(
                        OsvVulnerabilitySummary(
                            id="[link=https://evil.example]GHSA-test-0001[/link]"
                        ),
                    ),
                )
            ]

    monkeypatch.setattr("vexcalibur.sources.osv.OsvClient", FakeOsvClient)

    result = runner.invoke(
        cli.app,
        [
            "query-osv",
            "pkg:pypi/example@1.0.0",
            "--allow-public-osv",
        ],
    )

    assert result.exit_code == 0
    assert (
        "pkg:pypi/example@1.0.0: [link=https://evil.example]GHSA-test-0001[/link]" in result.output
    )


def test_query_osv_requires_public_osv_opt_in_without_traceback(monkeypatch) -> None:
    class FakeOsvClient:
        def __init__(self, **kwargs) -> None:
            raise AssertionError("public OSV client should not be constructed")

    monkeypatch.setattr("vexcalibur.sources.osv.OsvClient", FakeOsvClient)

    result = runner.invoke(cli.app, ["query-osv", "pkg:pypi/example@1.0.0"])

    assert result.exit_code == 1
    assert "OSV query failed" in result.output
    assert "--allow-public-osv" in result.output
    assert "Traceback" not in result.output


@pytest.mark.parametrize(
    "osv_url",
    (
        "https://api.osv.dev",
        " https://api.osv.dev ",
        "\thttps://api.osv.dev\n",
        "https://api.osv.dev/",
        "https://API.OSV.DEV",
        "https://api.osv.dev.",
        "https://api.osv.dev./",
        "https://api.osv.dev\u3002",
        "https://api.osv.dev\uff0e",
        "https://api.osv.dev\uff61",
    ),
)
def test_query_osv_rejects_public_osv_url_variants_without_traceback(
    monkeypatch,
    osv_url: str,
) -> None:
    class FakeOsvClient:
        def __init__(self, **kwargs) -> None:
            raise AssertionError("public OSV client should not be constructed")

    monkeypatch.setattr("vexcalibur.sources.osv.OsvClient", FakeOsvClient)

    result = runner.invoke(
        cli.app,
        [
            "query-osv",
            "pkg:pypi/example@1.0.0",
            "--osv-url",
            osv_url,
        ],
    )

    assert result.exit_code == 1
    assert "OSV query failed" in result.output
    assert "--allow-public-osv" in result.output
    assert "Traceback" not in result.output


def test_query_osv_allows_private_osv_url_without_public_opt_in(monkeypatch) -> None:
    captured_base_urls: list[str] = []

    class FakeOsvClient:
        def __init__(self, *, base_url: str) -> None:
            captured_base_urls.append(base_url)

        def query_batch(self, purls: list[PackageURL]) -> list[OsvQueryResult]:
            return []

    monkeypatch.setattr("vexcalibur.sources.osv.OsvClient", FakeOsvClient)

    result = runner.invoke(
        cli.app,
        [
            "query-osv",
            "pkg:pypi/example@1.0.0",
            "--osv-url",
            "https://osv.internal.example",
        ],
    )

    assert result.exit_code == 0
    assert captured_base_urls == ["https://osv.internal.example"]


@pytest.mark.parametrize(
    ("osv_url", "expected_message"),
    (
        ("api.osv.dev", "absolute https URL"),
        ("http://osv.internal.example", "must use https"),
        ("https://[::1", "absolute https URL"),
        ("https://osv.internal.example:bad", "port"),
        ("https://user@osv.internal.example", "userinfo"),
        ("https://osv.internal.example?debug=true", "params, query, or fragment"),
        ("https://osv.internal.example#fragment", "params, query, or fragment"),
    ),
)
def test_query_osv_rejects_invalid_osv_url_without_traceback(
    monkeypatch,
    osv_url: str,
    expected_message: str,
) -> None:
    class FakeOsvClient:
        def __init__(self, **kwargs) -> None:
            raise AssertionError("OSV client should not be constructed for invalid URL")

    monkeypatch.setattr("vexcalibur.sources.osv.OsvClient", FakeOsvClient)

    result = runner.invoke(
        cli.app,
        [
            "query-osv",
            "pkg:pypi/example@1.0.0",
            "--osv-url",
            osv_url,
            "--allow-public-osv",
        ],
    )

    assert result.exit_code == 1
    assert "OSV query failed" in result.output
    assert expected_message in result.output
    assert "Traceback" not in result.output


def test_query_osv_allows_cleartext_loopback_osv_url(monkeypatch) -> None:
    captured_base_urls: list[str] = []

    class FakeOsvClient:
        def __init__(self, *, base_url: str) -> None:
            captured_base_urls.append(base_url)

        def query_batch(self, purls: list[PackageURL]) -> list[OsvQueryResult]:
            return []

    monkeypatch.setattr("vexcalibur.sources.osv.OsvClient", FakeOsvClient)

    result = runner.invoke(
        cli.app,
        [
            "query-osv",
            "pkg:pypi/example@1.0.0",
            "--osv-url",
            "http://127.0.0.1:8080/",
        ],
    )

    assert result.exit_code == 0
    assert captured_base_urls == ["http://127.0.0.1:8080"]


def test_query_osv_requires_at_least_one_purl() -> None:
    result = runner.invoke(cli.app, ["query-osv"])

    assert result.exit_code == 2
    assert "Missing argument" in result.output


def test_query_osv_reports_invalid_purl_without_traceback() -> None:
    result = runner.invoke(cli.app, ["query-osv", "not a purl"])

    assert result.exit_code == 2
    assert "not a purl" in result.output
    assert "not a valid package URL" in result.output
    assert "Traceback" not in result.output


def test_query_osv_reports_osv_client_errors_without_traceback(monkeypatch) -> None:
    class FakeOsvClient:
        def __init__(self, **kwargs) -> None:
            pass

        def query_batch(self, purls: list[PackageURL]) -> list[OsvQueryResult]:
            raise OsvClientError("OSV API POST /v1/querybatch failed with HTTP 503")

    monkeypatch.setattr("vexcalibur.sources.osv.OsvClient", FakeOsvClient)

    result = runner.invoke(
        cli.app,
        ["query-osv", "pkg:pypi/example@1.0.0", "--allow-public-osv"],
    )

    assert result.exit_code == 1
    assert "OSV query failed: OSV API POST /v1/querybatch failed with HTTP 503" in result.output
    assert "Traceback" not in result.output


def test_generate_prints_deterministic_vex_json(monkeypatch) -> None:
    captured_queries: list[OsvPackageQuery] = []
    captured_base_urls: list[str] = []

    class FakeOsvClient:
        def __init__(self, *, base_url: str) -> None:
            captured_base_urls.append(base_url)

        def query_batch_packages(self, queries: list[OsvPackageQuery]) -> list[OsvQueryResult]:
            captured_queries.extend(queries)
            return [
                OsvQueryResult(
                    purl="pkg:npm/minimist@0.0.8",
                    vulnerabilities=(
                        OsvVulnerabilitySummary(
                            id="GHSA-minimist-0001",
                            modified=parse_timestamp("2026-01-02T00:00:00Z"),
                        ),
                    ),
                ),
                OsvQueryResult(
                    purl="pkg:pypi/django@1.2",
                    vulnerabilities=(
                        OsvVulnerabilitySummary(
                            id="GHSA-django-0001",
                            modified=parse_timestamp("2026-01-01T00:00:00Z"),
                        ),
                    ),
                ),
            ]

    monkeypatch.setattr("vexcalibur.sources.osv.OsvClient", FakeOsvClient)

    result = runner.invoke(
        cli.app,
        [
            "generate",
            str(FIXTURE_ROOT / "cyclonedx-json-simple.json"),
            "--timestamp",
            "2026-06-23T00:00:00Z",
            "--allow-public-osv",
        ],
    )

    assert result.exit_code == 0
    assert captured_base_urls == ["https://api.osv.dev"]
    assert [(query.purl.to_string(), query.version) for query in captured_queries] == [
        ("pkg:npm/minimist@0.0.8", None),
        ("pkg:pypi/django@1.2", None),
    ]
    assert result.output == (GOLDEN_ROOT / "cyclonedx-vex-simple.json").read_text(encoding="utf-8")


def test_generate_accepts_github_repo_source(monkeypatch) -> None:
    captured_repositories: list[str] = []
    captured_github_clients: list[tuple[str, str | None]] = []
    captured_queries: list[OsvPackageQuery] = []

    class FakeGithubSbomClient:
        def __init__(self, *, api_url: str, token: str | None) -> None:
            captured_github_clients.append((api_url, token))

        def component_identities(self, repository: str):
            captured_repositories.append(repository)
            return (
                ComponentIdentity(
                    ref="SPDXRef-pypi-django-1.2",
                    name="django",
                    version="1.2",
                    purl=PackageURL.from_string("pkg:pypi/django@1.2"),
                ),
            )

    class FakeOsvClient:
        def __init__(self, *, base_url: str) -> None:
            assert base_url == "https://api.osv.dev"

        def query_batch_packages(self, queries: list[OsvPackageQuery]) -> list[OsvQueryResult]:
            captured_queries.extend(queries)
            return []

    def fake_resolve_github_token(**kwargs) -> str:
        assert kwargs["token_env"] == "TOKEN"  # noqa: S105
        return "resolved-token"

    monkeypatch.setattr(generate_module, "GithubSbomClient", FakeGithubSbomClient)
    monkeypatch.setattr(generate_module, "resolve_github_token", fake_resolve_github_token)
    monkeypatch.setattr("vexcalibur.sources.osv.OsvClient", FakeOsvClient)

    result = runner.invoke(
        cli.app,
        [
            "generate",
            "--github-repo",
            "vexcalibur-dev/vexcalibur",
            "--github-token-env",
            "TOKEN",
            "--timestamp",
            "2026-06-23T00:00:00Z",
            "--allow-public-osv",
        ],
    )

    assert result.exit_code == 0
    assert captured_github_clients == [("https://api.github.com", "resolved-token")]
    assert captured_repositories == ["vexcalibur-dev/vexcalibur"]
    assert [(query.purl.to_string(), query.version) for query in captured_queries] == [
        ("pkg:pypi/django@1.2", None)
    ]
    assert '"bomFormat": "CycloneDX"' in result.output


def test_github_sbom_fetch_waits_for_osv_provenance_validation(monkeypatch) -> None:
    def unexpected_token_resolution(**kwargs) -> str:
        raise AssertionError("invalid OSV provenance must fail before GitHub authentication")

    class UnexpectedGithubSbomClient:
        def __init__(self, **kwargs) -> None:
            raise AssertionError("invalid OSV provenance must fail before GitHub client creation")

    monkeypatch.setattr(
        generate_module,
        "resolve_github_token",
        unexpected_token_resolution,
    )
    monkeypatch.setattr(
        generate_module,
        "GithubSbomClient",
        UnexpectedGithubSbomClient,
    )

    result = runner.invoke(
        cli.app,
        [
            "generate",
            "--github-repo",
            "vexcalibur-dev/vexcalibur",
            "--allow-public-osv",
            "--osv-source-name",
            "Example Security Feed",
            "--osv-source-url",
            "https://security.example.test/vulnerability-data",
        ],
    )

    assert result.exit_code == 1
    assert "canonical public OSV endpoint cannot use a provenance alias" in result.output
    assert "Traceback" not in result.output


@pytest.mark.parametrize(
    ("arguments", "diagnostic"),
    (
        (("--github-repo", "not-a-repository"), "OWNER/REPO"),
        (
            (
                "--github-repo",
                "vexcalibur-dev/vexcalibur",
                "--github-api-url",
                "http://github.example.test/api/v3",
            ),
            "HTTPS URL",
        ),
    ),
)
def test_invalid_github_inventory_options_fail_before_token_resolution(
    monkeypatch: pytest.MonkeyPatch,
    arguments: tuple[str, ...],
    diagnostic: str,
) -> None:
    token_resolutions: list[dict[str, object]] = []

    def unexpected_token_resolution(**kwargs: object) -> str:
        token_resolutions.append(kwargs)
        raise AssertionError("invalid GitHub options must fail before authentication")

    monkeypatch.setattr(
        generate_module,
        "resolve_github_token",
        unexpected_token_resolution,
    )

    result = runner.invoke(cli.app, ["generate", *arguments])

    assert result.exit_code == 1
    assert diagnostic in result.output
    assert "Traceback" not in result.output
    assert token_resolutions == []


def test_generate_accepts_github_repo_with_local_findings(
    monkeypatch,
    tmp_path: Path,
) -> None:
    class FakeGithubSbomClient:
        def __init__(self, *, api_url: str, token: str | None) -> None:
            pass

        def component_identities(self, repository: str):
            return (
                ComponentIdentity(
                    ref="SPDXRef-pypi-django-1.2",
                    name="django",
                    version="1.2",
                    purl=PackageURL.from_string("pkg:pypi/django@1.2"),
                ),
            )

    monkeypatch.setattr(generate_module, "GithubSbomClient", FakeGithubSbomClient)
    findings_path = tmp_path / "findings.json"
    findings_path.write_text(
        """
        {
          "findings": [
            {
              "id": "CVE-2026-0001",
              "component_ref": "SPDXRef-pypi-django-1.2",
              "analysis_state": "not_affected"
            }
          ]
        }
        """,
        encoding="utf-8",
    )

    result = runner.invoke(
        cli.app,
        [
            "generate",
            "--github-repo",
            "vexcalibur-dev/vexcalibur",
            "--no-gh-auth",
            "--findings-file",
            str(findings_path),
            "--timestamp",
            "2026-06-23T00:00:00Z",
        ],
    )

    assert result.exit_code == 0
    assert '"id": "CVE-2026-0001"' in result.output
    assert '"state": "not_affected"' in result.output


def test_generate_requires_input_file_or_github_repo() -> None:
    result = runner.invoke(cli.app, ["generate", "--allow-public-osv"])

    assert result.exit_code == 1
    assert "either INPUT_FILE or --github-repo is required" in result.output
    assert "Traceback" not in result.output


def test_generate_validates_input_before_renderer_options() -> None:
    result = runner.invoke(cli.app, ["generate", "--format", "openvex"])

    assert result.exit_code == 1
    assert "either INPUT_FILE or --github-repo is required" in result.output
    assert "--author is required" not in result.output
    assert "Traceback" not in result.output


def test_generate_disallows_input_file_with_github_repo() -> None:
    result = runner.invoke(
        cli.app,
        [
            "generate",
            str(FIXTURE_ROOT / "cyclonedx-json-simple.json"),
            "--github-repo",
            "vexcalibur-dev/vexcalibur",
            "--allow-public-osv",
        ],
    )

    assert result.exit_code == 1
    assert "INPUT_FILE cannot be combined with --github-repo" in result.output
    assert "Traceback" not in result.output


def test_generate_disallows_offline_with_github_repo() -> None:
    result = runner.invoke(
        cli.app,
        [
            "generate",
            "--github-repo",
            "vexcalibur-dev/vexcalibur",
            "--offline",
        ],
    )

    assert result.exit_code == 1
    assert "--offline cannot be combined with --github-repo" in result.output
    assert "Traceback" not in result.output


def test_generate_reports_github_sbom_errors_without_traceback(monkeypatch) -> None:
    class FakeGithubSbomClient:
        def __init__(self, *, api_url: str, token: str | None) -> None:
            pass

        def component_identities(self, repository: str):
            raise cli.GithubSbomError("GitHub SBOM API GET failed")

    monkeypatch.setattr(generate_module, "GithubSbomClient", FakeGithubSbomClient)

    result = runner.invoke(
        cli.app,
        [
            "generate",
            "--github-repo",
            "vexcalibur-dev/vexcalibur",
            "--allow-public-osv",
            "--no-gh-auth",
        ],
    )

    assert result.exit_code == 1
    assert "GitHub SBOM ingest failed" in result.output
    assert "GitHub SBOM API GET failed" in result.output
    assert "Traceback" not in result.output


def test_generate_requires_public_osv_opt_in_before_fetching_github_sbom(monkeypatch) -> None:
    class FakeGithubSbomClient:
        def __init__(self, *, api_url: str, token: str | None) -> None:
            raise AssertionError("GitHub SBOM should not be fetched before OSV policy validation")

    monkeypatch.setattr(generate_module, "GithubSbomClient", FakeGithubSbomClient)

    result = runner.invoke(
        cli.app,
        [
            "generate",
            "--github-repo",
            "vexcalibur-dev/vexcalibur",
            "--no-gh-auth",
        ],
    )

    assert result.exit_code == 1
    assert "VEX generation failed" in result.output
    assert "--allow-public-osv" in result.output
    assert "Traceback" not in result.output


def test_generate_reports_github_source_preflight_input_errors_without_traceback(
    monkeypatch,
) -> None:
    def reject_input(source: OsvSource) -> None:
        del source
        raise VulnerabilitySourceInputError("source preflight rejected the input")

    monkeypatch.setattr(OsvSource, "validate_before_inventory_load", reject_input)

    result = runner.invoke(
        cli.app,
        [
            "generate",
            "--github-repo",
            "vexcalibur-dev/vexcalibur",
            "--allow-public-osv",
            "--no-gh-auth",
        ],
    )

    assert result.exit_code == 1
    assert "SBOM ingest failed: source preflight rejected the input" in result.output
    assert "Traceback" not in result.output


@pytest.mark.parametrize(
    ("marker", "expected_repository", "expected_api_url", "expected_token_env", "expected_osv_url"),
    (
        (
            "github-repo-public-example",
            "vexcalibur-dev/vexcalibur",
            "https://api.github.com",
            None,
            "https://api.osv.dev",
        ),
        (
            "github-repo-enterprise-example",
            "internal/example",
            "https://github.example.test/api/v3",
            "GH_ENTERPRISE_TOKEN",
            "https://osv.internal.example",
        ),
    ),
)
def test_documented_github_repo_generate_examples_execute(
    monkeypatch,
    tmp_path: Path,
    marker: str,
    expected_repository: str,
    expected_api_url: str,
    expected_token_env: str | None,
    expected_osv_url: str,
) -> None:
    output_path = tmp_path / "vex.json"
    captured_base_urls: list[str] = []
    captured_github_clients: list[tuple[str, str | None]] = []
    captured_repositories: list[str] = []
    captured_token_requests: list[dict[str, object]] = []

    class FakeGithubSbomClient:
        def __init__(self, *, api_url: str, token: str | None) -> None:
            captured_github_clients.append((api_url, token))

        def component_identities(self, repository: str):
            captured_repositories.append(repository)
            return (
                ComponentIdentity(
                    ref="SPDXRef-pypi-django-1.2",
                    name="django",
                    version="1.2",
                    purl=PackageURL.from_string("pkg:pypi/django@1.2"),
                ),
            )

    class FakeOsvClient:
        def __init__(self, *, base_url: str) -> None:
            captured_base_urls.append(base_url)

        def query_batch_packages(self, queries: list[OsvPackageQuery]) -> list[OsvQueryResult]:
            return [
                OsvQueryResult(
                    purl="pkg:pypi/django@1.2",
                    vulnerabilities=(
                        OsvVulnerabilitySummary(
                            id="GHSA-django-0001",
                            modified=parse_timestamp("2026-01-01T00:00:00Z"),
                        ),
                    ),
                )
            ]

    def fake_resolve_github_token(**kwargs) -> str | None:
        captured_token_requests.append(dict(kwargs))
        if expected_token_env is None:
            return None
        return "resolved-token"

    monkeypatch.setattr(generate_module, "GithubSbomClient", FakeGithubSbomClient)
    monkeypatch.setattr(generate_module, "resolve_github_token", fake_resolve_github_token)
    monkeypatch.setattr("vexcalibur.sources.osv.OsvClient", FakeOsvClient)

    args = _documented_vexcalibur_generate_args(marker)
    args = [str(output_path) if arg.endswith("/vexcalibur-vex.json") else arg for arg in args]

    result = runner.invoke(cli.app, args)

    assert result.exit_code == 0
    assert result.output == ""
    assert captured_base_urls == [expected_osv_url]
    expected_token = None if expected_token_env is None else "resolved-token"
    assert captured_github_clients == [(expected_api_url, expected_token)]
    assert captured_repositories == [expected_repository]
    assert captured_token_requests == [
        {
            "api_url": expected_api_url,
            "token_env": expected_token_env,
            "allow_gh_cli": True,
        }
    ]
    generated = json.loads(output_path.read_text(encoding="utf-8"))
    assert generated["bomFormat"] == "CycloneDX"
    assert generated["components"] == [
        {
            "bom-ref": "SPDXRef-pypi-django-1.2",
            "name": "django",
            "purl": "pkg:pypi/django@1.2",
            "type": "library",
            "version": "1.2",
        }
    ]


def test_generate_requires_public_osv_opt_in_without_traceback(monkeypatch) -> None:
    class FakeOsvClient:
        def __init__(self, **kwargs) -> None:
            raise AssertionError("public OSV client should not be constructed")

    monkeypatch.setattr("vexcalibur.sources.osv.OsvClient", FakeOsvClient)

    result = runner.invoke(
        cli.app,
        ["generate", str(FIXTURE_ROOT / "cyclonedx-json-simple.json")],
    )

    assert result.exit_code == 1
    assert "VEX generation failed" in result.output
    assert "--allow-public-osv" in result.output
    assert "Traceback" not in result.output


def test_generate_rejects_unversioned_sbom_before_public_osv_policy(
    monkeypatch,
    tmp_path: Path,
) -> None:
    class FakeOsvClient:
        def __init__(self, **kwargs) -> None:
            raise AssertionError("OSV client should not be constructed without a query set")

    monkeypatch.setattr("vexcalibur.sources.osv.OsvClient", FakeOsvClient)
    sbom_path = tmp_path / "sbom.json"
    sbom_path.write_text(
        """
        {
          "bomFormat": "CycloneDX",
          "specVersion": "1.6",
          "version": 1,
          "components": [
            {
              "type": "library",
              "name": "django",
              "purl": "pkg:pypi/django"
            }
          ]
        }
        """,
        encoding="utf-8",
    )

    result = runner.invoke(cli.app, ["generate", str(sbom_path)])

    assert result.exit_code == 1
    assert "SBOM ingest failed" in result.output
    assert "versioned package URLs" in result.output
    assert "--allow-public-osv" not in result.output
    assert "Traceback" not in result.output


@pytest.mark.parametrize(
    "osv_url",
    (
        "https://api.osv.dev",
        " https://api.osv.dev ",
        "\thttps://api.osv.dev\n",
        "https://api.osv.dev/",
        "https://API.OSV.DEV",
        "https://api.osv.dev.",
        "https://api.osv.dev./",
        "https://api.osv.dev\u3002",
        "https://api.osv.dev\uff0e",
        "https://api.osv.dev\uff61",
    ),
)
def test_generate_rejects_public_osv_url_variants_without_traceback(
    monkeypatch,
    osv_url: str,
) -> None:
    class FakeOsvClient:
        def __init__(self, **kwargs) -> None:
            raise AssertionError("public OSV client should not be constructed")

    monkeypatch.setattr("vexcalibur.sources.osv.OsvClient", FakeOsvClient)

    result = runner.invoke(
        cli.app,
        [
            "generate",
            str(FIXTURE_ROOT / "cyclonedx-json-simple.json"),
            "--osv-url",
            osv_url,
        ],
    )

    assert result.exit_code == 1
    assert "--allow-public-osv" in result.output
    assert "Traceback" not in result.output


def test_generate_rejects_empty_osv_url_without_traceback(monkeypatch) -> None:
    class FakeOsvClient:
        def __init__(self, **kwargs) -> None:
            raise AssertionError("OSV client should not be constructed for an empty URL")

    monkeypatch.setattr("vexcalibur.sources.osv.OsvClient", FakeOsvClient)

    result = runner.invoke(
        cli.app,
        [
            "generate",
            str(FIXTURE_ROOT / "cyclonedx-json-simple.json"),
            "--osv-url",
            "",
            "--allow-public-osv",
        ],
    )

    assert result.exit_code == 1
    assert "--osv-url must not be empty" in result.output
    assert "Traceback" not in result.output


def test_generate_rejects_invalid_osv_url_without_traceback(monkeypatch) -> None:
    class FakeOsvClient:
        def __init__(self, **kwargs) -> None:
            raise AssertionError("OSV client should not be constructed for an invalid URL")

    monkeypatch.setattr("vexcalibur.sources.osv.OsvClient", FakeOsvClient)

    result = runner.invoke(
        cli.app,
        [
            "generate",
            str(FIXTURE_ROOT / "cyclonedx-json-simple.json"),
            "--osv-url",
            "https://osv.internal.example:bad",
        ],
    )

    assert result.exit_code == 1
    assert "VEX generation failed" in result.output
    assert "--osv-url port is invalid" in result.output
    assert "Traceback" not in result.output


def test_generate_allows_private_osv_url_without_public_opt_in(monkeypatch) -> None:
    captured_base_urls: list[str] = []

    class FakeOsvClient:
        def __init__(self, *, base_url: str) -> None:
            captured_base_urls.append(base_url)

        def query_batch_packages(self, queries: list[OsvPackageQuery]) -> list[OsvQueryResult]:
            return []

    monkeypatch.setattr("vexcalibur.sources.osv.OsvClient", FakeOsvClient)

    result = runner.invoke(
        cli.app,
        [
            "generate",
            str(FIXTURE_ROOT / "cyclonedx-json-simple.json"),
            "--timestamp",
            "2026-06-23T00:00:00Z",
            "--osv-url",
            "https://osv.internal.example",
        ],
    )

    assert result.exit_code == 0
    assert captured_base_urls == ["https://osv.internal.example"]


def test_generate_uses_paired_osv_provenance_alias_options(monkeypatch) -> None:
    class FakeOsvClient:
        def __init__(self, *, base_url: str) -> None:
            assert base_url == "https://osv.internal.example/private"

        def query_batch_packages(self, queries: list[OsvPackageQuery]) -> list[OsvQueryResult]:
            return [
                OsvQueryResult(
                    purl=queries[0].purl.to_string(),
                    version=queries[0].version,
                    vulnerabilities=(OsvVulnerabilitySummary(id="PRIVATE-2026-1"),),
                )
            ]

    monkeypatch.setattr("vexcalibur.sources.osv.OsvClient", FakeOsvClient)

    result = runner.invoke(
        cli.app,
        [
            "generate",
            str(FIXTURE_ROOT / "cyclonedx-json-simple.json"),
            "--timestamp",
            "2026-06-23T00:00:00Z",
            "--osv-url",
            "https://osv.internal.example/private",
            "--osv-source-name",
            "Example Security Feed",
            "--osv-source-url",
            "https://security.example.test/vulnerability-data",
        ],
    )

    assert result.exit_code == 0
    vulnerability = json.loads(result.output)["vulnerabilities"][0]
    assert vulnerability["source"] == {
        "name": "Example Security Feed",
        "url": "https://security.example.test/vulnerability-data",
    }


@pytest.mark.parametrize(
    "alias_args",
    (
        ["--osv-source-name", "Example Security Feed"],
        ["--osv-source-url", "https://security.example.test/vulnerability-data"],
    ),
)
def test_generate_rejects_unpaired_osv_provenance_alias_options(
    monkeypatch,
    alias_args: list[str],
) -> None:
    class FakeOsvClient:
        def __init__(self, **kwargs) -> None:
            raise AssertionError("unpaired provenance should fail before constructing a client")

    monkeypatch.setattr("vexcalibur.sources.osv.OsvClient", FakeOsvClient)

    result = runner.invoke(
        cli.app,
        [
            "generate",
            str(FIXTURE_ROOT / "cyclonedx-json-simple.json"),
            "--osv-url",
            "https://osv.internal.example",
            *alias_args,
        ],
    )

    assert result.exit_code == 1
    assert "must be provided together" in result.output
    assert "Traceback" not in result.output


def test_generate_rejects_osv_provenance_alias_with_local_findings(tmp_path: Path) -> None:
    findings_path = tmp_path / "findings.json"
    findings_path.write_text('{"findings": []}', encoding="utf-8")

    result = runner.invoke(
        cli.app,
        [
            "generate",
            str(FIXTURE_ROOT / "cyclonedx-json-simple.json"),
            "--findings-file",
            str(findings_path),
            "--osv-source-name",
            "Example Security Feed",
            "--osv-source-url",
            "https://security.example.test/vulnerability-data",
        ],
    )

    assert result.exit_code == 1
    assert "cannot be combined with --findings-file" in result.output
    assert "Traceback" not in result.output


def test_generate_offline_uses_local_findings_without_osv_client(
    monkeypatch,
    tmp_path: Path,
) -> None:
    class FakeOsvClient:
        def __init__(self, **kwargs) -> None:
            raise AssertionError("offline generation should not construct an OSV client")

    monkeypatch.setattr("vexcalibur.sources.osv.OsvClient", FakeOsvClient)
    findings_path = tmp_path / "findings.json"
    findings_path.write_text(
        """
        {
          "findings": [
            {
              "id": "CVE-2026-0001",
              "component_ref": "component:django",
              "analysis_state": "not_affected",
              "analysis_detail": "Reviewed and not affected."
            }
          ]
        }
        """,
        encoding="utf-8",
    )

    result = runner.invoke(
        cli.app,
        [
            "generate",
            str(FIXTURE_ROOT / "cyclonedx-json-simple.json"),
            "--offline",
            "--findings-file",
            str(findings_path),
            "--timestamp",
            "2026-06-23T00:00:00Z",
        ],
    )

    assert result.exit_code == 0
    assert '"id": "CVE-2026-0001"' in result.output
    assert '"state": "not_affected"' in result.output
    assert "Traceback" not in result.output


def test_generate_offline_accepts_xml_input_file(
    monkeypatch,
    tmp_path: Path,
) -> None:
    class FakeOsvClient:
        def __init__(self, **kwargs) -> None:
            raise AssertionError("offline generation should not construct an OSV client")

    monkeypatch.setattr("vexcalibur.sources.osv.OsvClient", FakeOsvClient)
    findings_path = tmp_path / "findings.json"
    findings_path.write_text(
        """
        {
          "findings": [
            {
              "id": "CVE-2026-0001",
              "component_ref": "component:django",
              "analysis_state": "not_affected",
              "analysis_detail": "Reviewed and not affected."
            }
          ]
        }
        """,
        encoding="utf-8",
    )

    result = runner.invoke(
        cli.app,
        [
            "generate",
            str(FIXTURE_ROOT / "cyclonedx-xml-simple.xml"),
            "--offline",
            "--findings-file",
            str(findings_path),
            "--timestamp",
            "2026-06-23T00:00:00Z",
        ],
    )

    assert result.exit_code == 0
    assert '"id": "CVE-2026-0001"' in result.output
    assert '"state": "not_affected"' in result.output
    assert "Traceback" not in result.output


def test_generate_offline_accepts_spdx3_input_file(
    monkeypatch,
    tmp_path: Path,
) -> None:
    class FakeOsvClient:
        def __init__(self, **kwargs) -> None:
            raise AssertionError("offline generation should not construct an OSV client")

    monkeypatch.setattr("vexcalibur.sources.osv.OsvClient", FakeOsvClient)
    findings_path = tmp_path / "findings.json"
    findings_path.write_text(
        """
        {
          "findings": [
            {
              "id": "CVE-2026-0001",
              "purl": "pkg:pypi/django@1.2",
              "analysis_state": "not_affected",
              "analysis_detail": "Reviewed and not affected."
            }
          ]
        }
        """,
        encoding="utf-8",
    )

    result = runner.invoke(
        cli.app,
        [
            "generate",
            str(FIXTURE_ROOT / "spdx3-json-simple.json"),
            "--offline",
            "--findings-file",
            str(findings_path),
            "--timestamp",
            "2026-06-23T00:00:00Z",
        ],
    )

    assert result.exit_code == 0
    assert '"id": "CVE-2026-0001"' in result.output
    assert '"state": "not_affected"' in result.output
    assert "pkg:pypi/django@1.2" in result.output
    assert "Traceback" not in result.output


@pytest.mark.parametrize("value", ([], {}))
def test_generate_rejects_malformed_spdx_type_without_traceback(tmp_path: Path, value) -> None:
    document = json.loads((FIXTURE_ROOT / "spdx3-json-simple.json").read_text())
    document["@graph"][0]["type"] = value
    sbom_path = tmp_path / "malformed.json"
    sbom_path.write_text(json.dumps(document))
    result = runner.invoke(
        cli.app,
        [
            "generate",
            str(sbom_path),
            "--offline",
            "--findings-file",
            str(FINDINGS_ROOT / "spdx3-input-findings.json"),
        ],
    )
    assert result.exit_code == 1
    assert "type values must be strings" in result.output
    assert "Traceback" not in result.output


def test_generate_reports_unsupported_sbom_formats_without_traceback(
    tmp_path: Path,
) -> None:
    sbom_path = tmp_path / "unknown.json"
    sbom_path.write_text('{"components": []}', encoding="utf-8")

    result = runner.invoke(
        cli.app,
        [
            "generate",
            str(sbom_path),
            "--offline",
            "--findings-file",
            str(FINDINGS_ROOT / "all-analysis-states.json"),
        ],
    )

    assert result.exit_code == 1
    assert "SBOM ingest failed" in result.output
    assert "expected CycloneDX 1.4-1.6 JSON or XML, SPDX 2.3 JSON" in result.output
    assert "Traceback" not in result.output


def test_generate_spdx3_input_supports_spdx3_output(tmp_path: Path) -> None:
    output_path = tmp_path / "vex.spdx3.json"

    result = runner.invoke(
        cli.app,
        [
            "generate",
            str(FIXTURE_ROOT / "spdx3-json-simple.json"),
            "--offline",
            "--findings-file",
            str(FINDINGS_ROOT / "spdx3-input-findings.json"),
            "--format",
            "spdx3",
            "--creator",
            "Example Security Team",
            "--timestamp",
            "2026-06-23T00:00:00Z",
            "--output",
            str(output_path),
        ],
    )

    assert result.exit_code == 0
    assert result.output == ""
    document = json.loads(output_path.read_text(encoding="utf-8"))
    packages = [
        element for element in document["@graph"] if element.get("type") == "software_Package"
    ]
    assert sorted(package["software_packageUrl"] for package in packages) == [
        "pkg:npm/minimist@0.0.8",
        "pkg:pypi/django@1.2",
    ]


def test_generate_findings_file_uses_local_findings_without_osv_client(
    monkeypatch,
    tmp_path: Path,
) -> None:
    class FakeOsvClient:
        def __init__(self, **kwargs) -> None:
            raise AssertionError("local findings generation should not construct an OSV client")

    monkeypatch.setattr("vexcalibur.sources.osv.OsvClient", FakeOsvClient)
    findings_path = tmp_path / "findings.json"
    findings_path.write_text(
        """
        {
          "findings": [
            {
              "id": "CVE-2026-0001",
              "component_ref": "component:django"
            }
          ]
        }
        """,
        encoding="utf-8",
    )

    result = runner.invoke(
        cli.app,
        [
            "generate",
            str(FIXTURE_ROOT / "cyclonedx-json-simple.json"),
            "--findings-file",
            str(findings_path),
            "--timestamp",
            "2026-06-23T00:00:00Z",
        ],
    )

    assert result.exit_code == 0
    assert '"id": "CVE-2026-0001"' in result.output
    assert "Traceback" not in result.output


def test_generate_findings_file_disallows_public_osv_opt_in(tmp_path: Path) -> None:
    findings_path = tmp_path / "findings.json"
    findings_path.write_text('{"findings": []}', encoding="utf-8")

    result = runner.invoke(
        cli.app,
        [
            "generate",
            str(FIXTURE_ROOT / "cyclonedx-json-simple.json"),
            "--findings-file",
            str(findings_path),
            "--allow-public-osv",
        ],
    )

    assert result.exit_code != 0
    assert "--allow-public-osv cannot be combined with --findings-file" in result.output
    assert "Traceback" not in result.output


@pytest.mark.parametrize("osv_url", ("https://osv.internal.example", "https://api.osv.dev"))
def test_generate_findings_file_disallows_osv_url(tmp_path: Path, osv_url: str) -> None:
    findings_path = tmp_path / "findings.json"
    findings_path.write_text('{"findings": []}', encoding="utf-8")

    result = runner.invoke(
        cli.app,
        [
            "generate",
            str(FIXTURE_ROOT / "cyclonedx-json-simple.json"),
            "--findings-file",
            str(findings_path),
            "--osv-url",
            osv_url,
        ],
    )

    assert result.exit_code != 0
    assert "--osv-url cannot be combined with --findings-file" in result.output
    assert "Traceback" not in result.output


def test_generate_offline_requires_findings_file() -> None:
    result = runner.invoke(
        cli.app,
        [
            "generate",
            str(FIXTURE_ROOT / "cyclonedx-json-simple.json"),
            "--offline",
        ],
    )

    assert result.exit_code != 0
    assert "--offline requires --findings-file" in result.output
    assert "Traceback" not in result.output


def test_generate_reports_local_findings_errors_without_traceback(tmp_path: Path) -> None:
    findings_path = tmp_path / "findings.json"
    findings_path.write_text(
        '{"findings": [{"id": "CVE-2026-0001", "component_ref": "component:missing"}]}',
        encoding="utf-8",
    )

    result = runner.invoke(
        cli.app,
        [
            "generate",
            str(FIXTURE_ROOT / "cyclonedx-json-simple.json"),
            "--findings-file",
            str(findings_path),
        ],
    )

    assert result.exit_code == 1
    assert "Local findings ingest failed" in result.output
    assert "unknown component_ref" in result.output
    assert "Traceback" not in result.output


def test_generate_writes_output_file(monkeypatch, tmp_path: Path) -> None:
    def fake_generate_vex_from_sbom(**kwargs) -> GenerationResult:
        return GenerationResult("{}\n", (), ())

    monkeypatch.setattr(
        generate_command,
        "generate_vex_from_sbom_result",
        fake_generate_vex_from_sbom,
    )
    output_path = tmp_path / "vex.json"

    result = runner.invoke(
        cli.app,
        [
            "generate",
            str(FIXTURE_ROOT / "cyclonedx-json-simple.json"),
            "--timestamp",
            "2026-06-23T00:00:00Z",
            "--output",
            str(output_path),
        ],
    )

    assert result.exit_code == 0
    assert result.output == ""
    assert output_path.read_text(encoding="utf-8") == "{}\n"


def test_generate_accepts_xml_input_file(monkeypatch) -> None:
    captured_input_files: list[Path] = []

    def fake_generate_vex_from_sbom(**kwargs) -> GenerationResult:
        captured_input_files.append(kwargs["input_file"])
        return GenerationResult("{}\n", (), ())

    monkeypatch.setattr(
        generate_command,
        "generate_vex_from_sbom_result",
        fake_generate_vex_from_sbom,
    )

    result = runner.invoke(
        cli.app,
        [
            "generate",
            str(FIXTURE_ROOT / "cyclonedx-xml-simple.xml"),
            "--timestamp",
            "2026-06-23T00:00:00Z",
        ],
    )

    assert result.exit_code == 0
    assert result.output == "{}\n"
    assert captured_input_files == [FIXTURE_ROOT / "cyclonedx-xml-simple.xml"]


def test_generate_rejects_unknown_option_with_usage_status() -> None:
    result = runner.invoke(cli.app, ["generate", "--not-an-option"])

    assert result.exit_code == 2
    assert "Traceback" not in result.output


def test_generate_reports_invalid_timestamp_without_traceback() -> None:
    result = runner.invoke(
        cli.app,
        [
            "generate",
            str(FIXTURE_ROOT / "cyclonedx-json-simple.json"),
            "--timestamp",
            "not a timestamp",
        ],
    )

    assert result.exit_code == 2
    assert "not a valid ISO-8601 timestamp" in result.output
    assert "Traceback" not in result.output


def test_generate_reports_unencodable_purl_without_querying_provider(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def unexpected_query(*args, **kwargs):
        pytest.fail("Malformed inventory must not reach the provider")

    monkeypatch.setattr("vexcalibur.sources.osv.OsvClient", unexpected_query)
    path = tmp_path / "sbom.json"
    path.write_text(
        json.dumps(
            {
                "bomFormat": "CycloneDX",
                "specVersion": "1.6",
                "components": [
                    {
                        "type": "library",
                        "name": "demo",
                        "bom-ref": "demo",
                        "purl": "pkg:pypi/\ud800@1",
                    }
                ],
            }
        ),
        encoding="utf-8",
    )

    result = runner.invoke(cli.app, ["generate", str(path)])

    assert result.exit_code == 1
    assert "SBOM ingest failed:" in result.output
    assert "Traceback" not in result.output
    assert result.output.encode("utf-8")


def test_generate_reports_sbom_errors_without_traceback(tmp_path: Path) -> None:
    sbom_path = tmp_path / "invalid.json"
    sbom_path.write_text("{not json", encoding="utf-8")

    result = runner.invoke(cli.app, ["generate", str(sbom_path)])

    assert result.exit_code == 1
    assert "SBOM ingest failed" in result.output
    assert "not valid JSON" in result.output
    assert "Traceback" not in result.output


def test_generate_reports_osv_errors_without_traceback(monkeypatch) -> None:
    class FakeOsvClient:
        def __init__(self, **kwargs) -> None:
            pass

        def query_batch_packages(self, queries: list[OsvPackageQuery]) -> list[OsvQueryResult]:
            raise OsvClientError("OSV API POST /v1/querybatch failed with HTTP 503")

    monkeypatch.setattr("vexcalibur.sources.osv.OsvClient", FakeOsvClient)

    result = runner.invoke(
        cli.app,
        [
            "generate",
            str(FIXTURE_ROOT / "cyclonedx-json-simple.json"),
            "--allow-public-osv",
        ],
    )

    assert result.exit_code == 1
    assert "OSV query failed: OSV API POST /v1/querybatch failed with HTTP 503" in result.output
    assert "Traceback" not in result.output


def test_generate_reports_output_write_errors_without_traceback(
    monkeypatch,
    tmp_path: Path,
) -> None:
    def fake_generate_vex_from_sbom(**kwargs) -> GenerationResult:
        return GenerationResult("{}\n", (), ())

    monkeypatch.setattr(
        generate_command,
        "generate_vex_from_sbom_result",
        fake_generate_vex_from_sbom,
    )

    result = runner.invoke(
        cli.app,
        [
            "generate",
            str(FIXTURE_ROOT / "cyclonedx-json-simple.json"),
            "--output",
            str(tmp_path),
        ],
    )

    assert result.exit_code == 1
    assert "Could not write VEX output" in result.output
    assert "Traceback" not in result.output


def test_vexcalibur_root_shows_help_without_args() -> None:
    result = runner.invoke(cli.app, ["--help"])

    assert result.exit_code == 0
    assert "query-osv" in result.output
    assert "generate" in result.output


def test_generate_help_advertises_spdx3_input() -> None:
    result = runner.invoke(cli.app, ["generate", "--help"], terminal_width=120)

    assert result.exit_code == 0
    help_text = " ".join(Text.from_ansi(result.output).plain.replace("│", " ").split())
    assert "SPDX 3 JSON-LD" in help_text
    assert "SPDX 2.3 JSON" in help_text


def test_generate_openvex_matches_golden() -> None:
    result = runner.invoke(
        cli.app,
        [
            "generate",
            str(FIXTURE_ROOT / "cyclonedx-json-simple.json"),
            "--findings-file",
            str(FINDINGS_ROOT / "all-analysis-states.json"),
            "--offline",
            "--format",
            "openvex",
            "--author",
            "Vexcalibur Test Maintainers",
            "--author-role",
            "Document producer",
            "--timestamp",
            "2026-06-23T00:00:00Z",
        ],
    )

    assert result.exit_code == 0
    assert result.output == (GOLDEN_ROOT / "openvex-vex-all-analysis-states.json").read_text(
        encoding="utf-8"
    )


def _revision_args(findings: Path) -> list[str]:
    return [
        "generate",
        str(FIXTURE_ROOT / "cyclonedx-json-simple.json"),
        "--findings-file",
        str(findings),
        "--offline",
        "--format",
        "openvex",
        "--author",
        "Team",
    ]


@pytest.mark.parametrize(
    "with_report",
    [
        False,
        pytest.param(
            True,
            marks=pytest.mark.skipif(os.name == "nt", reason="Report publication requires POSIX"),
        ),
    ],
)
def test_openvex_local_revision_workflow(tmp_path: Path, with_report: bool) -> None:
    path = tmp_path / "findings.json"
    finding = {"id": "CVE-1", "component_ref": "component:django"}
    path.write_text(json.dumps({"findings": [finding]}), encoding="utf-8")
    first = tmp_path / "first.json"
    second = tmp_path / "second.json"
    document_id = "https://example.test/security/vex"
    args = [*_revision_args(path), "--document-id", document_id]
    initial = runner.invoke(
        cli.app, [*args, "--timestamp", "2026-01-01T00:00:00Z", "--output", str(first)]
    )
    assert initial.exit_code == 0
    original = json.loads(first.read_bytes())
    assert original["@id"] == document_id
    assert original["statements"][0]["vulnerability"] == {"name": "CVE-1"}
    unchanged = runner.invoke(cli.app, [*args, "--previous", str(first)])
    assert unchanged.exit_code == 0
    assert unchanged.stdout == first.read_text(encoding="utf-8")

    finding.update(source_url="https://example.test/1", description="Parser error.")
    path.write_text(json.dumps({"findings": [finding]}), encoding="utf-8")
    report = tmp_path / "report.json"
    updated = runner.invoke(
        cli.app,
        [
            *_revision_args(path),
            "--previous",
            str(first),
            "--timestamp",
            "2026-01-02T00:00:00Z",
            "--output",
            str(second),
            *(["--execution-report", str(report)] if with_report else []),
        ],
    )
    assert updated.exit_code == 0, updated.output
    if with_report:
        assert json.loads(report.read_bytes())["output_format"] == "openvex"
    revision = json.loads(second.read_bytes())
    assert revision["@id"] == document_id
    assert revision["version"] == 2
    assert revision["timestamp"] == original["timestamp"]
    assert revision["last_updated"] == "2026-01-02T00:00:00Z"
    assert revision["statements"][0]["vulnerability"] == {
        "name": "CVE-1",
        "@id": finding["source_url"],
        "description": finding["description"],
    }
    repeated = runner.invoke(cli.app, [*args, "--previous", str(second)])
    assert repeated.exit_code == 0
    assert repeated.stdout == second.read_text(encoding="utf-8")
    mismatch = runner.invoke(
        cli.app, [*_revision_args(path), "--previous", str(second), "--document-id", "urn:test:2"]
    )
    assert mismatch.exit_code == 1
    assert "does not match" in mismatch.stderr
    assert json.loads(first.read_bytes()) == original


def test_revision_protects_the_file_read_after_previous_is_replaced(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    previous = tmp_path / "previous.json"
    output = tmp_path / "output.json"
    original = (GOLDEN_ROOT / "openvex-vex-all-analysis-states.json").read_bytes()
    previous.write_bytes(original)
    execute = cli.GenerateCommandRequest.execute

    def swap_paths(request: cli.GenerateCommandRequest) -> GenerationResult:
        result = execute(request)
        previous.rename(output)
        previous.write_bytes(b"replacement")
        return result

    monkeypatch.setattr(cli.GenerateCommandRequest, "execute", swap_paths)
    args = _revision_args(FINDINGS_ROOT / "all-analysis-states.json")
    result = runner.invoke(cli.app, [*args, "--previous", str(previous), "--output", str(output)])
    assert result.exit_code == 1
    assert "must not replace" in result.stderr
    assert output.read_bytes() == original
    assert previous.read_bytes() == b"replacement"


@pytest.mark.parametrize("target", ["--output", "--execution-report"])
@pytest.mark.parametrize("alias", ["direct", "symlink", "hardlink"])
def test_previous_openvex_is_never_a_destination(tmp_path: Path, target: str, alias: str) -> None:
    previous = tmp_path / "previous.json"
    contents = (GOLDEN_ROOT / "openvex-vex-all-analysis-states.json").read_bytes()
    previous.write_bytes(contents)
    destination = tmp_path / "alias.json"
    if alias == "direct":
        destination = previous
    elif alias == "hardlink":
        destination.hardlink_to(previous)
    else:
        destination.symlink_to(previous)
    args = [
        *_revision_args(FINDINGS_ROOT / "all-analysis-states.json"),
        "--previous",
        str(previous),
        target,
        str(destination),
    ]
    for extra in ([], ["--unknown-option"]):
        result = runner.invoke(cli.app, [*args, *extra])
        assert result.exit_code == (2 if extra else 1)
        assert previous.read_bytes() == contents
        assert destination.read_bytes() == contents
        assert "Traceback" not in result.output


@pytest.mark.parametrize(
    "payload",
    [
        b"\xff",
        b'{"version":1,"version":2}',
        b'{"version":NaN}',
        b'{"version":1e999}',
        b"[" * 101 + b"]" * 101,
        b"9" * 1001,
        b"null",
        b"{",
        b'{"private_note":"not-for-logs"}',
    ],
)
def test_previous_openvex_requires_strict_json(tmp_path: Path, payload: bytes) -> None:
    path = tmp_path / "previous.json"
    path.write_bytes(payload)
    args = _revision_args(FINDINGS_ROOT / "all-analysis-states.json")
    result = runner.invoke(cli.app, [*args, "--previous", str(path)])
    assert result.exit_code == 1
    assert "previous openvex" in result.stderr.lower()
    assert "not-for-logs" not in result.output
    assert "Traceback" not in result.output
    assert not result.stdout


def test_previous_openvex_requires_bounded_regular_file(tmp_path: Path) -> None:
    path = tmp_path / "previous.json"
    args = _revision_args(FINDINGS_ROOT / "all-analysis-states.json")
    with path.open("wb") as stream:
        stream.truncate(cli.MAX_GENERATED_DOCUMENT_BYTES + 1)
    for invalid, message in [(path, "byte limit"), (tmp_path, "regular file")]:
        result = runner.invoke(cli.app, [*args, "--previous", str(invalid)])
        assert result.exit_code == 1
        assert message in result.stderr
        assert "Traceback" not in result.output


@pytest.mark.parametrize("option", ["--previous", "--document-id"])
@pytest.mark.parametrize("output_format", ["spdx3", "cyclonedx", "csaf"])
def test_revision_options_are_openvex_only(option: str, output_format: str) -> None:
    result = runner.invoke(
        cli.app,
        [
            "generate",
            DOCUMENTED_INPUT_PATHS["sbom.json"],
            "--format",
            output_format,
            option,
            "unused",
        ],
    )
    assert result.exit_code == 1
    assert "require --format openvex" in result.stderr


def test_documented_openvex_local_example_executes(tmp_path: Path) -> None:
    output_path = tmp_path / "openvex.json"
    args = _documented_generate_args(
        DOCS_ROOT / "how-to" / "generate-openvex.md",
        "openvex-local-example",
    )
    args = [str(output_path) if arg.endswith("/vexcalibur-openvex.json") else arg for arg in args]

    result = runner.invoke(cli.app, args)

    assert result.exit_code == 0
    assert result.output == ""
    document = json.loads(output_path.read_text(encoding="utf-8"))
    assert document["@context"] == "https://openvex.dev/ns/v0.2.0"
    assert document["author"] == "Example Security Team"
    assert len(document["statements"]) == 5


def test_generate_openvex_requires_author_before_network(monkeypatch) -> None:
    class FakeGithubSbomClient:
        def __init__(self, **kwargs) -> None:
            raise AssertionError("GitHub must not be contacted before OpenVEX option validation")

    monkeypatch.setattr(generate_module, "GithubSbomClient", FakeGithubSbomClient)

    result = runner.invoke(
        cli.app,
        [
            "generate",
            "--github-repo",
            "vexcalibur-dev/vexcalibur",
            "--format",
            "openvex",
            "--allow-public-osv",
        ],
    )

    assert result.exit_code == 1
    assert "--author is required with --format openvex" in result.output
    assert "Traceback" not in result.output


def test_generate_rejects_openvex_metadata_with_cyclonedx_before_network(monkeypatch) -> None:
    class FakeOsvClient:
        def __init__(self, **kwargs) -> None:
            raise AssertionError("OSV must not be contacted before format option validation")

    monkeypatch.setattr("vexcalibur.sources.osv.OsvClient", FakeOsvClient)

    result = runner.invoke(
        cli.app,
        [
            "generate",
            str(FIXTURE_ROOT / "cyclonedx-json-simple.json"),
            "--author",
            "Example Security Team",
            "--allow-public-osv",
        ],
    )

    assert result.exit_code == 1
    assert "--author and --author-role require --format openvex" in result.output
    assert "Traceback" not in result.output


def test_generate_openvex_rejects_empty_author_without_traceback() -> None:
    result = runner.invoke(
        cli.app,
        [
            "generate",
            str(FIXTURE_ROOT / "cyclonedx-json-simple.json"),
            "--findings-file",
            str(FINDINGS_ROOT / "all-analysis-states.json"),
            "--format",
            "openvex",
            "--author",
            " ",
        ],
    )

    assert result.exit_code == 1
    assert "VEX generation failed: OpenVEX output requires a nonempty author" in result.output
    assert "Traceback" not in result.output


def test_generate_openvex_rejects_empty_findings_without_writing_output(
    tmp_path: Path,
) -> None:
    findings_path = tmp_path / "findings.json"
    findings_path.write_text('{"findings": []}', encoding="utf-8")
    output_path = tmp_path / "openvex.json"

    result = runner.invoke(
        cli.app,
        [
            "generate",
            str(FIXTURE_ROOT / "cyclonedx-json-simple.json"),
            "--findings-file",
            str(findings_path),
            "--offline",
            "--format",
            "openvex",
            "--author",
            "Example Security Team",
            "--output",
            str(output_path),
        ],
    )

    assert result.exit_code == 1
    assert "requires at least one vulnerability finding" in result.output
    assert not output_path.exists()
    assert "Traceback" not in result.output


def test_generate_openvex_rejects_affected_finding_without_action(
    tmp_path: Path,
) -> None:
    findings_path = tmp_path / "findings.json"
    findings_path.write_text(
        """
        {
          "findings": [
            {
              "id": "CVE-2026-0001",
              "component_ref": "component:django",
              "analysis_state": "exploitable",
              "analysis_detail": "The vulnerable feature is reachable."
            }
          ]
        }
        """,
        encoding="utf-8",
    )

    result = runner.invoke(
        cli.app,
        [
            "generate",
            str(FIXTURE_ROOT / "cyclonedx-json-simple.json"),
            "--findings-file",
            str(findings_path),
            "--offline",
            "--format",
            "openvex",
            "--author",
            "Example Security Team",
        ],
    )

    assert result.exit_code == 1
    assert "requires an action_statement" in result.output
    assert "Traceback" not in result.output


def test_generate_csaf_matches_golden(monkeypatch) -> None:
    monkeypatch.setattr(csaf_module, "__version__", "0.3.0")

    result = runner.invoke(
        cli.app,
        [
            "generate",
            str(FIXTURE_ROOT / "cyclonedx-json-simple.json"),
            "--findings-file",
            str(FINDINGS_ROOT / "all-analysis-states.json"),
            "--offline",
            "--format",
            "csaf",
            *_csaf_metadata_args(namespace="https://security.example.com", status="final"),
            "--timestamp",
            "2026-07-15T00:00:00Z",
        ],
    )

    assert result.exit_code == 0
    assert result.output == (GOLDEN_ROOT / "csaf-vex-all-analysis-states.json").read_text(
        encoding="utf-8"
    )


def test_documented_csaf_local_example_executes(tmp_path: Path) -> None:
    output_path = tmp_path / "acme-vex-2026-001.json"
    args = _documented_generate_args(
        DOCS_ROOT / "how-to" / "generate-csaf.md",
        "csaf-local-example",
    )
    args = [str(output_path) if arg.endswith("/acme-vex-2026-001.json") else arg for arg in args]

    result = runner.invoke(cli.app, args)

    assert result.exit_code == 0
    assert result.output == ""
    document = json.loads(output_path.read_text(encoding="utf-8"))
    assert document["document"]["category"] == "csaf_vex"
    assert document["document"]["tracking"]["id"] == "ACME-VEX-2026-001"
    assert len(document["vulnerabilities"]) == 5


def test_generate_csaf_lists_every_missing_required_option_before_network(monkeypatch) -> None:
    class FakeGithubSbomClient:
        def __init__(self, **kwargs) -> None:
            raise AssertionError("GitHub must not be contacted before CSAF option validation")

    monkeypatch.setattr(generate_module, "GithubSbomClient", FakeGithubSbomClient)

    result = runner.invoke(
        cli.app,
        [
            "generate",
            "--github-repo",
            "vexcalibur-dev/vexcalibur",
            "--format",
            "csaf",
            "--allow-public-osv",
        ],
    )

    assert result.exit_code == 1
    for option in (
        "--csaf-document-id",
        "--csaf-document-title",
        "--csaf-publisher-name",
        "--csaf-publisher-namespace",
        "--csaf-publisher-category",
    ):
        assert option in result.output
    assert "required with --format csaf" in result.output
    assert "Traceback" not in result.output


def test_generate_csaf_defaults_to_version_2_and_draft_status() -> None:
    result = runner.invoke(
        cli.app,
        [
            "generate",
            str(FIXTURE_ROOT / "cyclonedx-json-simple.json"),
            "--findings-file",
            str(FINDINGS_ROOT / "all-analysis-states.json"),
            "--offline",
            "--format",
            "csaf",
            *_csaf_metadata_args(),
            "--timestamp",
            "2026-07-15T00:00:00Z",
        ],
    )

    assert result.exit_code == 0
    document = json.loads(result.output)
    assert document["document"]["csaf_version"] == "2.0"
    assert document["document"]["tracking"]["status"] == "draft"


def test_generate_csaf_rejects_unsupported_version_before_network(monkeypatch) -> None:
    class FakeGithubSbomClient:
        def __init__(self, **kwargs) -> None:
            raise AssertionError("GitHub must not be contacted before CSAF option validation")

    monkeypatch.setattr(generate_module, "GithubSbomClient", FakeGithubSbomClient)

    result = runner.invoke(
        cli.app,
        [
            "generate",
            "--github-repo",
            "vexcalibur-dev/vexcalibur",
            "--format",
            "csaf",
            *_csaf_metadata_args(),
            "--csaf-version",
            "2.1",
            "--allow-public-osv",
        ],
    )

    assert result.exit_code == 1
    assert "--csaf-version must be 2.0" in result.output
    assert "Traceback" not in result.output


@pytest.mark.parametrize(
    ("option", "value"),
    (
        ("--csaf-document-status", "withdrawn"),
        ("--csaf-publisher-category", "translator"),
    ),
)
def test_generate_csaf_rejects_unsupported_metadata_enum(
    option: str,
    value: str,
) -> None:
    args = [
        "generate",
        str(FIXTURE_ROOT / "cyclonedx-json-simple.json"),
        "--format",
        "csaf",
        *_csaf_metadata_args(),
        option,
        value,
    ]

    result = runner.invoke(cli.app, args)

    assert result.exit_code != 0
    assert value in result.output
    assert "Traceback" not in result.output


@pytest.mark.parametrize(
    "namespace",
    (
        "ftp://security.example.test",
        "https://exa mple.test",
        "https://security.example.test/%zz",
        "https://sécurity.example.test",
        "https://security.example.test/\x7f",
        "https://security.example.test/path|value",
    ),
)
def test_generate_csaf_rejects_invalid_namespace_before_network(
    monkeypatch,
    namespace: str,
) -> None:
    class FakeGithubSbomClient:
        def __init__(self, **kwargs) -> None:
            raise AssertionError("GitHub must not be contacted before CSAF option validation")

    monkeypatch.setattr(generate_module, "GithubSbomClient", FakeGithubSbomClient)

    result = runner.invoke(
        cli.app,
        [
            "generate",
            "--github-repo",
            "vexcalibur-dev/vexcalibur",
            "--format",
            "csaf",
            *_csaf_metadata_args(namespace=namespace),
            "--allow-public-osv",
        ],
    )

    assert result.exit_code == 1
    assert "publisher_namespace" in result.output
    assert "Traceback" not in result.output


@pytest.mark.parametrize("output_format", ("cyclonedx", "openvex"))
def test_generate_rejects_csaf_metadata_with_other_formats_before_network(
    monkeypatch,
    output_format: str,
) -> None:
    class FakeGithubSbomClient:
        def __init__(self, **kwargs) -> None:
            raise AssertionError("GitHub must not be contacted before format option validation")

    monkeypatch.setattr(generate_module, "GithubSbomClient", FakeGithubSbomClient)
    args = [
        "generate",
        "--github-repo",
        "vexcalibur-dev/vexcalibur",
        "--format",
        output_format,
        "--csaf-document-id",
        "ACME-VEX-2026-001",
        "--allow-public-osv",
    ]
    if output_format == "openvex":
        args.extend(("--author", "Example Security Team"))

    result = runner.invoke(cli.app, args)

    assert result.exit_code == 1
    assert "--csaf-document-id require --format csaf" in result.output
    assert "Traceback" not in result.output


@pytest.mark.parametrize("author_option", ("--author", "--author-role"))
def test_generate_csaf_rejects_openvex_metadata_before_network(
    monkeypatch,
    author_option: str,
) -> None:
    class FakeGithubSbomClient:
        def __init__(self, **kwargs) -> None:
            raise AssertionError("GitHub must not be contacted before format option validation")

    monkeypatch.setattr(generate_module, "GithubSbomClient", FakeGithubSbomClient)

    result = runner.invoke(
        cli.app,
        [
            "generate",
            "--github-repo",
            "vexcalibur-dev/vexcalibur",
            "--format",
            "csaf",
            *_csaf_metadata_args(),
            author_option,
            "Document producer",
            "--allow-public-osv",
        ],
    )

    assert result.exit_code == 1
    assert "--author and --author-role require --format openvex" in result.output
    assert "Traceback" not in result.output


def test_generate_csaf_enforces_output_filename_before_network(
    monkeypatch,
    tmp_path: Path,
) -> None:
    class FakeGithubSbomClient:
        def __init__(self, **kwargs) -> None:
            raise AssertionError("GitHub must not be contacted before filename validation")

    monkeypatch.setattr(generate_module, "GithubSbomClient", FakeGithubSbomClient)
    output_path = tmp_path / "wrong-name.json"

    result = runner.invoke(
        cli.app,
        [
            "generate",
            "--github-repo",
            "vexcalibur-dev/vexcalibur",
            "--format",
            "csaf",
            *_csaf_metadata_args(),
            "--output",
            str(output_path),
            "--allow-public-osv",
        ],
    )

    assert result.exit_code == 1
    assert "basename must be 'acme-vex-2026-001.json'" in result.output
    assert not output_path.exists()
    assert "Traceback" not in result.output


@pytest.mark.parametrize("line_terminator", ("\n", "\r", "\u2028", "\u2029"))
def test_generate_csaf_rejects_document_id_line_terminators_before_filename_and_network(
    monkeypatch,
    tmp_path: Path,
    line_terminator: str,
) -> None:
    class FakeGithubSbomClient:
        def __init__(self, **kwargs) -> None:
            raise AssertionError("GitHub must not be contacted before CSAF ID validation")

    monkeypatch.setattr(generate_module, "GithubSbomClient", FakeGithubSbomClient)
    output_path = tmp_path / "acme_vex.json"

    result = runner.invoke(
        cli.app,
        [
            "generate",
            "--github-repo",
            "vexcalibur-dev/vexcalibur",
            "--format",
            "csaf",
            *_csaf_metadata_args(document_id=f"ACME{line_terminator}VEX"),
            "--output",
            str(output_path),
            "--allow-public-osv",
        ],
    )

    assert result.exit_code == 1
    assert "document_id must not contain line terminators" in result.output
    assert not output_path.exists()
    assert "Traceback" not in result.output


def test_generate_csaf_accepts_the_derived_output_filename(tmp_path: Path) -> None:
    output_path = tmp_path / "acme-vex-2026-001.json"

    result = runner.invoke(
        cli.app,
        [
            "generate",
            str(FIXTURE_ROOT / "cyclonedx-json-simple.json"),
            "--findings-file",
            str(FINDINGS_ROOT / "all-analysis-states.json"),
            "--offline",
            "--format",
            "csaf",
            *_csaf_metadata_args(),
            "--timestamp",
            "2026-07-15T00:00:00Z",
            "--output",
            str(output_path),
        ],
    )

    assert result.exit_code == 0
    assert result.output == ""
    assert json.loads(output_path.read_text(encoding="utf-8"))["document"]["category"] == "csaf_vex"


def test_generate_spdx3_matches_golden(monkeypatch) -> None:
    monkeypatch.setattr(spdx3_module, "__version__", "0.3.0")

    result = runner.invoke(
        cli.app,
        [
            "generate",
            str(FIXTURE_ROOT / "cyclonedx-json-simple.json"),
            "--findings-file",
            str(FINDINGS_ROOT / "all-analysis-states.json"),
            "--offline",
            "--format",
            "spdx3",
            "--creator",
            "Vexcalibur Test Maintainers",
            "--timestamp",
            "2026-06-23T00:00:00Z",
        ],
    )

    assert result.exit_code == 0
    assert result.output == (GOLDEN_ROOT / "spdx3-vex-all-analysis-states.json").read_text(
        encoding="utf-8"
    )


def test_documented_spdx3_local_example_executes(tmp_path: Path) -> None:
    output_path = tmp_path / "vex.spdx3.json"
    args = _documented_generate_args(
        DOCS_ROOT / "how-to" / "generate-spdx3.md",
        "spdx3-local-example",
    )
    args = [str(output_path) if arg.endswith("/vex.spdx3.json") else arg for arg in args]

    result = runner.invoke(cli.app, args)

    assert result.exit_code == 0
    assert result.output == ""
    document = json.loads(output_path.read_text(encoding="utf-8"))
    assert document["@context"] == "https://spdx.org/rdf/3.0.1/spdx-context.jsonld"
    relationship_types = [
        element["type"]
        for element in document["@graph"]
        if str(element.get("type", "")).endswith("VulnAssessmentRelationship")
    ]
    assert len(relationship_types) == 5


@pytest.mark.parametrize("version, count", [("spdx2", 1), ("spdx3", 2)])
def test_documented_spdx_input_example_executes(tmp_path: Path, version: str, count: int) -> None:
    output_path = tmp_path / "vexcalibur-vex.json"
    args = _documented_generate_args(
        DOCS_ROOT / "how-to" / f"use-{version}-sbom-input.md",
        f"{version}-input-example",
    )
    args = [str(output_path) if arg.endswith("/vexcalibur-vex.json") else arg for arg in args]
    args = [str(output_path) if arg == "vex.json" else arg for arg in args]
    args = [
        str(FINDINGS_ROOT / f"{version}-input-findings.json")
        if arg == DOCUMENTED_INPUT_PATHS["findings.json"]
        else arg
        for arg in args
    ]

    result = runner.invoke(cli.app, args)

    assert result.exit_code == 0
    assert result.output == ""
    document = json.loads(output_path.read_text(encoding="utf-8"))
    assert document["bomFormat"] == "CycloneDX"
    assert len(document["vulnerabilities"]) == count


def test_generate_spdx3_requires_creator_before_network(monkeypatch) -> None:
    class FakeGithubSbomClient:
        def __init__(self, **kwargs) -> None:
            raise AssertionError("GitHub must not be contacted before SPDX option validation")

    monkeypatch.setattr(generate_module, "GithubSbomClient", FakeGithubSbomClient)

    result = runner.invoke(
        cli.app,
        [
            "generate",
            "--github-repo",
            "vexcalibur-dev/vexcalibur",
            "--format",
            "spdx3",
            "--allow-public-osv",
        ],
    )

    assert result.exit_code == 1
    assert "--creator is required with --format spdx3" in result.output
    assert "Traceback" not in result.output


@pytest.mark.parametrize("output_format", ("cyclonedx", "openvex", "csaf"))
def test_generate_rejects_creator_with_other_formats_before_network(
    monkeypatch,
    output_format: str,
) -> None:
    class FakeOsvClient:
        def __init__(self, **kwargs) -> None:
            raise AssertionError("OSV must not be contacted before format option validation")

    monkeypatch.setattr("vexcalibur.sources.osv.OsvClient", FakeOsvClient)

    args = [
        "generate",
        str(FIXTURE_ROOT / "cyclonedx-json-simple.json"),
        "--format",
        output_format,
        "--creator",
        "Example Security Team",
        "--allow-public-osv",
    ]
    if output_format == "openvex":
        args.extend(("--author", "Example Security Team"))
    if output_format == "csaf":
        args.extend(_csaf_metadata_args())

    result = runner.invoke(cli.app, args)

    assert result.exit_code == 1
    assert "--creator requires --format spdx3" in result.output
    assert "Traceback" not in result.output


def test_generate_spdx3_rejects_openvex_metadata_before_network(monkeypatch) -> None:
    class FakeOsvClient:
        def __init__(self, **kwargs) -> None:
            raise AssertionError("OSV must not be contacted before format option validation")

    monkeypatch.setattr("vexcalibur.sources.osv.OsvClient", FakeOsvClient)

    result = runner.invoke(
        cli.app,
        [
            "generate",
            str(FIXTURE_ROOT / "cyclonedx-json-simple.json"),
            "--format",
            "spdx3",
            "--creator",
            "Example Security Team",
            "--author",
            "Example Security Team",
            "--allow-public-osv",
        ],
    )

    assert result.exit_code == 1
    assert "--author and --author-role require --format openvex" in result.output
    assert "Traceback" not in result.output


def test_generate_spdx3_rejects_empty_creator_without_traceback() -> None:
    result = runner.invoke(
        cli.app,
        [
            "generate",
            str(FIXTURE_ROOT / "cyclonedx-json-simple.json"),
            "--findings-file",
            str(FINDINGS_ROOT / "all-analysis-states.json"),
            "--format",
            "spdx3",
            "--creator",
            " ",
        ],
    )

    assert result.exit_code == 1
    assert "VEX generation failed: SPDX output requires a nonempty creator" in result.output
    assert "Traceback" not in result.output


def test_vexy_compat_root_shows_help_without_args() -> None:
    result = runner.invoke(vexy.app, ["--help"])

    assert result.exit_code == 0
    assert "legacy vexy" in result.output


def test_vexy_rejects_invalid_osv_url_without_traceback(monkeypatch) -> None:
    class FakeOsvClient:
        def __init__(self, **kwargs) -> None:
            raise AssertionError("OSV client should not be constructed for an invalid URL")

    monkeypatch.setattr("vexcalibur.sources.osv.OsvClient", FakeOsvClient)

    result = runner.invoke(
        vexy.app,
        [
            "--in-file",
            str(FIXTURE_ROOT / "cyclonedx-json-simple.json"),
            "--output",
            "-",
            "--osv-url",
            "https://osv.internal.example:bad",
        ],
    )

    assert result.exit_code == 1
    assert "VEX generation failed" in result.output
    assert "--osv-url port is invalid" in result.output
    assert "Traceback" not in result.output


def _documented_vexcalibur_generate_args(marker: str) -> list[str]:
    return _documented_generate_args(
        DOCS_ROOT / "how-to" / "generate-cyclonedx-vex.md",
        marker,
    )


def _csaf_metadata_args(
    *,
    document_id: str = "ACME-VEX-2026-001",
    namespace: str = "https://security.example.test",
    status: str | None = None,
) -> list[str]:
    args = [
        "--csaf-document-id",
        document_id,
        "--csaf-document-title",
        "ACME component exploitability assessment",
        "--csaf-publisher-name",
        "ACME Product Security",
        "--csaf-publisher-namespace",
        namespace,
        "--csaf-publisher-category",
        "vendor",
    ]
    if status is not None:
        args.extend(("--csaf-document-status", status))
    return args


def _documented_generate_args(path: Path, marker: str) -> list[str]:
    command = _extract_marked_bash_command(path, marker)
    args = shlex.split(command)
    assert args[:2] == ["vexcalibur", "generate"]
    return [DOCUMENTED_INPUT_PATHS.get(arg, arg) for arg in args[1:]]


def _extract_marked_bash_command(path: Path, marker: str) -> str:
    content = path.read_text(encoding="utf-8")
    start = f"<!-- {marker}:start -->"
    end = f"<!-- {marker}:end -->"
    marked = content.split(start, maxsplit=1)[1].split(end, maxsplit=1)[0]
    command_block = marked.split("```bash", maxsplit=1)[1].split("```", maxsplit=1)[0]
    return command_block.strip().replace("\\\n", " ")
