"""Bounded local-file reads for untrusted document inputs."""

from __future__ import annotations

import os
import stat
from collections.abc import Callable
from pathlib import Path

from vexcalibur.execution_report_filesystem import (
    _close_descriptor,
    _defer_keyboard_interrupt,
)

_READ_CHUNK_BYTES = 64 * 1024


class BoundedFileReadError(ValueError):
    """Raised when an input is not a readable, bounded regular file."""


def read_bounded_regular_file(
    path: Path,
    *,
    max_bytes: int,
    description: str,
) -> bytes:
    """Read at most ``max_bytes`` from one opened regular-file descriptor.

    Symbolic links are supported when their opened target is a regular file.
    FIFOs, devices, sockets, directories, and other non-regular targets are
    rejected after a nonblocking open and before any content is read.
    """
    content, _ = read_bounded_regular_file_with_stat(
        path, max_bytes=max_bytes, description=description
    )
    return content


def read_bounded_regular_file_with_stat(
    path: Path, *, max_bytes: int, description: str
) -> tuple[bytes, os.stat_result]:
    """Return bounded content and the identity of the descriptor it came from."""
    content = bytearray()
    status = consume_bounded_regular_file(
        path, max_bytes=max_bytes, description=description, consume=content.extend
    )
    return bytes(content), status


def consume_bounded_regular_file(
    path: Path, *, max_bytes: int, description: str, consume: Callable[[bytes], None]
) -> os.stat_result:
    """Stream bounded chunks to a consumer. Discard partial results on failure."""
    flags = os.O_RDONLY
    flags |= getattr(os, "O_BINARY", 0)
    flags |= getattr(os, "O_CLOEXEC", 0)
    flags |= getattr(os, "O_NONBLOCK", 0)

    descriptor = -1
    try:
        try:
            with _defer_keyboard_interrupt():
                descriptor = os.open(path, flags)
        except OSError as exc:
            msg = f"Could not read {description}: {exc}"
            raise BoundedFileReadError(msg) from exc
        try:
            file_status = os.fstat(descriptor)
        except OSError as exc:
            msg = f"Could not inspect {description}: {exc}"
            raise BoundedFileReadError(msg) from exc

        if not stat.S_ISREG(file_status.st_mode):
            msg = f"{description} must resolve to a regular file"
            raise BoundedFileReadError(msg)
        if file_status.st_size > max_bytes:
            msg = f"{description} exceeds the {max_bytes} byte limit"
            raise BoundedFileReadError(msg)

        remaining = max_bytes + 1
        while remaining:
            try:
                chunk = os.read(descriptor, min(_READ_CHUNK_BYTES, remaining))
            except OSError as exc:
                msg = f"Could not read {description}: {exc}"
                raise BoundedFileReadError(msg) from exc
            if not chunk:
                break
            remaining -= len(chunk)
            if remaining == 0:
                msg = f"{description} exceeds the {max_bytes} byte limit"
                raise BoundedFileReadError(msg)
            consume(chunk)
        return file_status
    finally:
        _close_descriptor(descriptor)
