"""Offline snapshot integrity and freshness checks."""

import hashlib
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from typer.testing import CliRunner

from vexcalibur import api, cli, input_file, snapshot
from vexcalibur.cli import app

PAYLOAD = b"\x00\r\n\x1a" * 40000
DIGEST = hashlib.sha256(PAYLOAD).hexdigest()
NOW = datetime(2026, 12, 1, tzinfo=timezone.utc)
DAY = timedelta(days=1)


@pytest.fixture
def archive(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    path = tmp_path / "private-fixture.zip"
    path.write_bytes(PAYLOAD)
    monkeypatch.setattr(snapshot, "_utc_now", lambda: NOW)
    return path


def _verify(path: Path, *, issued=NOW, digest=DIGEST, age=DAY):
    return api.verify_snapshot(path, sha256=digest, snapshot_at=issued, max_age=age)


def test_expiry_during_read(archive: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    consume = snapshot.consume_bounded_regular_file

    def delayed(*args, **kwargs):
        status = consume(*args, **kwargs)
        monkeypatch.setattr(snapshot, "_utc_now", lambda: NOW + timedelta(seconds=1))
        return status

    monkeypatch.setattr(snapshot, "consume_bounded_regular_file", delayed)
    with pytest.raises(api.SnapshotVerificationError, match="maximum age"):
        _verify(archive, issued=NOW - DAY)


def test_growth_never_reaches_consumer(archive: Path) -> None:
    received = bytearray()

    def append_during_read(chunk):
        if not received:
            with archive.open("ab") as stream:
                stream.write(b"excess")
        received.extend(chunk)

    with pytest.raises(input_file.BoundedFileReadError, match="exceeds"):
        input_file.consume_bounded_regular_file(
            archive, max_bytes=len(PAYLOAD), description="snapshot", consume=append_during_read
        )
    assert received and PAYLOAD.startswith(received)


def _command(path: Path):
    return CliRunner().invoke(
        app,
        [
            "verify-snapshot",
            str(path),
            "--sha256",
            DIGEST,
            "--snapshot-at",
            "2026-12-01T00:00:00Z",
            "--max-age-seconds",
            "1",
        ],
    )


def test_private_path_errors(archive: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    real_stat = Path.stat

    def denied(path, *args, **kwargs):
        if path == archive:
            raise PermissionError(str(path))
        return real_stat(path, *args, **kwargs)

    monkeypatch.setattr(Path, "stat", denied)
    result = _command(archive)
    assert result.exit_code == 1
    assert "readable local" in result.stderr
    assert archive.name not in result.output


def test_network_path_rejected_before_access(monkeypatch: pytest.MonkeyPatch) -> None:
    path = Path(r"\\private-host\share\archive")
    real_stat = Path.stat

    def local_only(candidate, *args, **kwargs):
        assert candidate != path
        return real_stat(candidate, *args, **kwargs)

    monkeypatch.setattr(Path, "stat", local_only)
    with pytest.raises(api.SnapshotVerificationError, match="local snapshot path"):
        _verify(path)
    assert _command(path).exit_code == 1


@pytest.mark.parametrize("stream", ["output", "error"])
def test_redirect_alias(archive: Path, monkeypatch: pytest.MonkeyPatch, stream: str) -> None:
    alias = archive.with_suffix(".alias")
    os.link(archive, alias)
    with alias.open("ab") as target:
        monkeypatch.setattr(
            cli, f"_standard_{stream}_descriptor", lambda: ((target.fileno(), stream),)
        )
        result = _command(archive)
    assert result.exit_code == 1
    assert not result.output
    assert archive.read_bytes() == PAYLOAD


def test_exact_age_and_size_limits(archive: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(snapshot, "MAX_SNAPSHOT_BYTES", len(PAYLOAD))
    issued = (NOW - DAY).astimezone(timezone(timedelta(hours=-6)))
    result = _verify(archive, issued=issued, digest=DIGEST.upper())
    assert result == api.SnapshotReceipt(DIGEST, len(PAYLOAD), NOW - DAY, NOW)
    assert result.snapshot_at.tzinfo is timezone.utc
    assert archive.read_bytes() == PAYLOAD
    assert list(archive.parent.iterdir()) == [archive]


@pytest.mark.parametrize(
    ("options", "message"),
    [
        ({"digest": "0" * 64}, "mismatch"),
        ({"digest": "x" * 64}, "hexadecimal"),
        ({"digest": DIGEST + "\n"}, "hexadecimal"),
        ({"issued": NOW.replace(tzinfo=None)}, "UTC offset"),
        ({"issued": datetime.min.replace(tzinfo=timezone(timedelta(hours=1)))}, "UTC range"),
        ({"issued": NOW + timedelta(microseconds=1)}, "future"),
        ({"issued": NOW - DAY - timedelta(microseconds=1)}, "maximum age"),
        ({"age": timedelta(0)}, "positive"),
        ({"age": -DAY}, "positive"),
    ],
)
def test_invalid_snapshot(archive: Path, options, message: str) -> None:
    with pytest.raises(api.SnapshotVerificationError, match=message):
        _verify(archive, **options)


def test_unusable_snapshot(archive: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(snapshot, "MAX_SNAPSHOT_BYTES", len(PAYLOAD) - 1)
    with pytest.raises(api.SnapshotVerificationError, match="readable"):
        _verify(archive)
    archive.write_bytes(b"")
    with pytest.raises(api.SnapshotVerificationError, match="empty"):
        _verify(archive, digest=hashlib.sha256(b"").hexdigest())
    archive.unlink()
    with pytest.raises(api.SnapshotVerificationError, match="readable"):
        _verify(archive)
    assert not archive.exists()


def test_truncation_after_open(archive: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    real_consume = snapshot.consume_bounded_regular_file

    def truncated(path, *, consume, **kwargs):
        def only_first(chunk):
            if path.stat().st_size == len(PAYLOAD):
                consume(chunk)
                path.write_bytes(chunk)

        return real_consume(path, consume=only_first, **kwargs)

    monkeypatch.setattr(snapshot, "consume_bounded_regular_file", truncated)
    with pytest.raises(api.SnapshotVerificationError, match="changed size"):
        _verify(archive)


@pytest.mark.parametrize(
    ("timestamp", "seconds", "status"),
    [
        ("2026-11-30T00:00:00Z", "86400", 0),
        ("2026-11-30T00:00:00Z", "86399", 1),
        ("2026-11-30T00:00:00Z", "0", 2),
        ("2026-02-30T00:00:00Z", "1", 1),
        ("2026-1-1T00:00:00Z", "1", 1),
    ],
)
def test_command(archive: Path, timestamp: str, seconds: str, status: int) -> None:
    result = CliRunner().invoke(
        app,
        [
            "verify-snapshot",
            str(archive),
            "--sha256",
            DIGEST,
            "--snapshot-at",
            timestamp,
            "--max-age-seconds",
            seconds,
        ],
    )
    assert result.exit_code == status, result.output
    if status:
        assert result.stderr
        assert not result.stdout
        assert "private-fixture" not in result.stderr
    else:
        assert DIGEST in result.stdout
        assert str(len(PAYLOAD)) in result.stdout
