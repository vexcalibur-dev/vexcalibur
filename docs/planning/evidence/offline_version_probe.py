"""Fixture-only experiment; not a general OSV importer or matcher."""

import hashlib
import json
import sqlite3
import sys
from contextlib import closing
from itertools import pairwise
from pathlib import Path
from tempfile import TemporaryDirectory
from zipfile import ZipFile

from packageurl import PackageURL
from packaging.utils import canonicalize_name
from univers import versions as v

FIXTURE_DIGEST = bytes.fromhex(
    "11cc848c6b14af6923b2f0925af7284bba3b0f44ca0022b7006e63982e1904e9"  # pragma: allowlist secret
)


def check_ordering():
    for cls, versions in [
        (v.PypiVersion, ("2.0.dev1", "2.0rc1", "2.0", "2.0.post1")),
        (v.SemverVersion, ("1.0.0-rc.2", "1.0.0-rc.10", "1.0.0")),
        (v.MavenVersion, ("1.0-rc1", "1.0", "1.0-sp1")),
        (v.RubygemsVersion, ("1.0.pre", "1.0", "1.0.1")),
        (v.GolangVersion, ("v1.2.3", "v1.2.4-0.20250101000000-abcdef012345", "v1.2.4")),
        (v.NugetVersion, ("1.0.0-beta", "1.0.0", "1.0.1")),
        (v.DebianVersion, ("1.0~rc1", "1.0", "1:0.1-1")),
        (v.RpmVersion, ("1.0~rc1", "1.0", "1.0-1")),
    ]:
        parsed = list(map(cls, versions))
        assert all(a < b for a, b in pairwise(parsed)), cls
    assert v.MavenVersion("1.0") == v.MavenVersion("1.0.Final")
    assert v.NugetVersion("1.0.0-beta") == v.NugetVersion("1.0.0-BETA")
    a, b = map(v.SemverVersion, ("1.0.0+one", "1.0.0+two"))
    assert a <= b and b <= a and a != b


def read(path):
    return sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True)


def build(path):
    missing = path.with_suffix(".absent")
    try:
        read(missing)
    except sqlite3.OperationalError:
        assert not missing.exists()
    else:
        raise AssertionError("missing database opened")
    with TemporaryDirectory(dir=path.parent) as stage:
        candidate = Path(stage) / path.name
        prepare(candidate)
        verify(candidate)
        candidate.replace(path)


def prepare(path):
    archive = Path("db/osv-scalibr/PyPI/all.zip")
    if hashlib.sha256(archive.read_bytes()).digest() != FIXTURE_DIGEST:
        raise ValueError("expected the synthetic fixture archive")
    with ZipFile(archive) as source, closing(sqlite3.connect(path)) as db:
        db.execute("CREATE TABLE records (name TEXT, advisory TEXT)")
        for member in source.namelist():
            raw = source.read(member)
            record = json.loads(raw)
            name = record["affected"][0]["package"]["name"]
            db.execute("INSERT INTO records VALUES (?, ?)", (canonicalize_name(name), raw))
        db.commit()


def inspect(db, item):
    p = PackageURL.from_string(item["purl"])
    if p.type != "pypi":
        return [], {"npm": "missing"}.get(p.type, "unsupported")
    if p.qualifiers or p.subpath:
        return [], "identity"
    version = v.PypiVersion(p.version)
    hits = []
    gap = None
    for (raw,) in db.execute(
        "SELECT advisory FROM records WHERE name=?", (canonicalize_name(p.name),)
    ):
        record = json.loads(raw)
        if record.get("withdrawn"):
            continue
        affected = record["affected"][0]
        matched = p.version in affected.get("versions", [])
        for interval in affected.get("ranges", []):
            if interval["type"] != "ECOSYSTEM":
                gap = "range"
                continue
            start, end = interval["events"]
            lower = start["introduced"]
            if lower == "0" or v.PypiVersion(lower) <= version:
                if "fixed" in end:
                    matched = version < v.PypiVersion(end["fixed"])
                else:
                    matched = version <= v.PypiVersion(end["last_affected"])
        if matched:
            hits.append(int(record["id"].split("-")[-1]))
            if hits[-1] == 1:
                assert record["aliases"] == ["CVE-2026-99991"]
    return sorted(hits), gap


def verify(path):
    expected = {
        "boundaries": [
            ([5], "range"),
            ([1, 5], "range"),
            ([1, 2], "range"),
            ([1], "range"),
            ([], "range"),
        ],
        "normalized": [([1, 2], "range")],
        "duplicates": [([1, 2], "range")] * 2,
        "identity": [([1, 2], "range")] * 3 + [([], "identity")] * 2,
        "negative": [([], None)],
        "git_only": [([], "range")],
        "unknown": [([], "unsupported")],
        "missing": [([], "missing")],
        "mixed": [([1, 2], "range"), ([], "unsupported")],
        "mixed_missing": [([1, 2], "range"), ([], "missing")],
    }
    with closing(read(path)) as db:
        for case, wanted in expected.items():
            inputs = json.loads(Path(case + ".cdx.json").read_bytes())["components"]
            actual = {item["bom-ref"]: inspect(db, item) for item in inputs}
            assert list(actual.values()) == wanted, (case, actual)
        try:
            db.execute("CREATE TABLE unexpected (x INTEGER)")
        except sqlite3.OperationalError as error:
            assert "readonly" in str(error)
        else:
            raise AssertionError("write succeeded")
    print(sys.version.split()[0], sqlite3.sqlite_version, "10 inventories; 8 ordering cases passed")


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("run with assertions enabled")
    check_ordering()
    snapshot = Path("snapshot.sqlite")
    if sys.argv[1:] == ["build"]:
        if snapshot.exists():
            raise FileExistsError(snapshot)
        build(snapshot)
    verify(snapshot)
