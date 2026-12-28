"""Read-only verification of local snapshot bytes against trusted metadata."""

import hashlib
import re
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path, PureWindowsPath

from vexcalibur.input_file import consume_bounded_regular_file

MAX_SNAPSHOT_BYTES = 4 * 1024**3


class SnapshotVerificationError(ValueError):
    """The snapshot or the caller's verification parameters failed validation."""


@dataclass(frozen=True)
class SnapshotReceipt:
    """Digest, size and UTC timestamps for the bytes read, not a guarantee about future reads."""

    sha256: str
    size_bytes: int
    snapshot_at: datetime
    checked_at: datetime


def require_local_path(path: Path) -> None:
    """Reject explicit UNC and Windows device paths before any filesystem access."""
    if not isinstance(path, Path) or PureWindowsPath(path).drive.startswith("\\\\"):
        raise SnapshotVerificationError("Supply a local snapshot path.")


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def verify_snapshot(
    path: Path, *, sha256: str, snapshot_at: datetime, max_age: timedelta
) -> SnapshotReceipt:
    """Check the digest and freshness of a nonempty local file without extracting it.

    Args:
        path: Regular file of at most 4 GiB.
        sha256: Expected SHA-256 in hexadecimal from a trusted source.
        snapshot_at: Trusted source timestamp with a UTC offset, not the file's mtime.
        max_age: Positive maximum age, inclusive, at the end of verification.

    Returns:
        A receipt for this read. It doesn't certify the file format, coverage or origin.

    Raises:
        SnapshotVerificationError: Invalid parameters, unreadable or invalid file,
            digest mismatch, future timestamp or expired snapshot.
    """
    require_local_path(path)
    if not isinstance(sha256, str) or not re.fullmatch("[0-9a-fA-F]{64}", sha256):
        raise SnapshotVerificationError("Expected a 64-digit hexadecimal SHA-256 digest.")
    if not isinstance(max_age, timedelta) or max_age <= timedelta(0):
        raise SnapshotVerificationError("Maximum age must be positive.")
    try:
        if not isinstance(snapshot_at, datetime) or snapshot_at.utcoffset() is None:
            raise TypeError
        issued = snapshot_at.astimezone(timezone.utc)
    except TypeError:
        raise SnapshotVerificationError("Snapshot timestamp must include a UTC offset.") from None
    except (OverflowError, ValueError):
        raise SnapshotVerificationError("Snapshot timestamp is outside the UTC range.") from None

    digest = hashlib.sha256()
    size = 0

    def update(chunk: bytes) -> None:
        nonlocal size
        size += len(chunk)
        digest.update(chunk)

    try:
        status = consume_bounded_regular_file(
            path, description="snapshot", max_bytes=MAX_SNAPSHOT_BYTES, consume=update
        )
    except (OSError, ValueError):
        raise SnapshotVerificationError(
            "Supply a readable local snapshot file of at most 4 GiB."
        ) from None
    if not size or size != status.st_size:
        raise SnapshotVerificationError("Snapshot is empty or changed size during verification.")
    if digest.hexdigest() != sha256.lower():
        raise SnapshotVerificationError("Snapshot SHA-256 mismatch.")
    now = _utc_now()
    if issued > now:
        raise SnapshotVerificationError("Snapshot timestamp is in the future.")
    if now - issued > max_age:
        raise SnapshotVerificationError("Snapshot exceeds the maximum age.")
    return SnapshotReceipt(digest.hexdigest(), size, issued, now)
