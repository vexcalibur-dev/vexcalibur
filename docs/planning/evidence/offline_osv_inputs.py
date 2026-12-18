"""Build synthetic inputs for the offline matcher comparison. Run in an empty directory."""

import json
from pathlib import Path
from zipfile import ZipFile, ZipInfo

TIME = "2026-12-01T00:00:00Z"
PACKAGE = {"ecosystem": "PyPI", "name": "demo-pkg"}
RANGE = {"type": "ECOSYSTEM", "events": [{"introduced": "1.0"}, {"fixed": "2.0"}]}
GIT = {
    "type": "GIT",
    "repo": "https://example.invalid/demo",
    "events": [{"introduced": "0"}, {"fixed": "1" * 40}],
}


def advisory(number, affected, **extra):
    return {
        "id": f"PYSEC-2026-{number}",
        "modified": TIME,
        "published": TIME,
        "summary": "Synthetic advisory",
        "affected": [{"package": PACKAGE, **affected}],
        **extra,
    }


def component(ref, version, name="demo-pkg", kind="pypi", suffix=""):
    return {
        "type": "library",
        "bom-ref": ref,
        "name": name,
        "version": version,
        "purl": f"pkg:{kind}/{name}@{version}{suffix}",
    }


def main():
    db = Path("db/osv-scalibr/PyPI")
    db.mkdir(parents=True)
    records = [
        advisory(1, {"ranges": [RANGE]}, aliases=["CVE-2026-99991"]),
        advisory(2, {"versions": ["1.5"]}),
        advisory(3, {"versions": ["1.5"]}, withdrawn=TIME),
        advisory(4, {"ranges": [GIT]}),
        advisory(
            5,
            {
                "ranges": [
                    {"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"last_affected": "1.0"}]}
                ]
            },
        ),
    ]
    git_only = advisory(6, {"ranges": [GIT]})
    git_only["affected"][0]["package"] = {"ecosystem": "PyPI", "name": "git-only"}
    records.append(git_only)
    with ZipFile(db / "all.zip", "x") as archive:
        for record in records:
            archive.writestr(ZipInfo(record["id"] + ".json"), json.dumps(record))

    installed = component("first", "1.5")
    cases = {
        "boundaries": [component(v, v) for v in ("0.9", "1.0", "1.5", "2.0rc1", "2.0")],
        "identity": [
            installed,
            component("duplicate", "1.5"),
            component("normalized", "1.5", "Demo_Pkg"),
            component("qualified", "1.5", suffix="?arch=x86_64"),
            component("subpath", "1.5", suffix="#src"),
        ],
        "unknown": [component("unsupported", "1.5", kind="generic")],
        "mixed": [installed, component("unsupported", "1.5", kind="generic")],
        "missing": [component("missing", "1.5", kind="npm")],
        "mixed_missing": [installed, component("missing", "1.5", kind="npm")],
        "git_only": [component("git", "1.5", "git-only")],
        "normalized": [component("normalized", "1.5", "Demo_Pkg")],
        "duplicates": [installed, component("duplicate", "1.5")],
        "negative": [component("other", "1.5", "different")],
    }
    for case, components in cases.items():
        document = {
            "bomFormat": "CycloneDX",
            "specVersion": "1.5",
            "version": 1,
            "components": components,
        }
        with Path(case + ".cdx.json").open("x", encoding="utf-8") as output:
            json.dump(document, output)


if __name__ == "__main__":
    main()
