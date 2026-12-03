"""I/O for paths the user explicitly supplied on the command line.

CLI-supplied paths are trusted user choices, unlike repository-derived paths.
They are still opened without following symlinks and are size-bounded. Writes
are atomic and never widen permissions.
"""

from __future__ import annotations

import errno
import os
import stat
import tempfile
from typing import Optional

from .errors import InputError, ResourceError
from .limits import READ_CHUNK, LimitPolicy
from .paths import decode_bytes


def read_external_bytes(path: str, policy: LimitPolicy, *, label: str = "file") -> bytes:
    if not isinstance(path, str) or not path:
        raise InputError(f"{label} path must be a non-empty string")
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0)
    flags |= getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise InputError(f"{label} is a symlink; refusing to follow", detail=path) from exc
        raise InputError(f"cannot open {label}", detail=str(exc)) from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise InputError(f"{label} is not a regular file", detail=path)
        if st.st_size > policy.max_report_size:
            raise ResourceError(f"{label} exceeds size limit", detail=str(st.st_size))
        chunks = []
        total = 0
        while True:
            chunk = os.read(fd, READ_CHUNK)
            if not chunk:
                break
            total += len(chunk)
            if total > policy.max_report_size:
                raise ResourceError(f"{label} exceeds size limit", detail=str(total))
            chunks.append(chunk)
        return b"".join(chunks)
    finally:
        os.close(fd)


def read_external_text(path: str, policy: LimitPolicy, *, label: str = "file") -> str:
    return decode_bytes(read_external_bytes(path, policy, label=label), path)


def write_file_atomic(path: str, data: bytes, *, mode: int = 0o644) -> None:
    """Write via a private temp file in the same directory, then replace."""
    parent = os.path.dirname(os.path.abspath(path)) or "."
    if not os.path.isdir(parent):
        raise InputError("output directory does not exist", detail=parent)
    fd, tmp = tempfile.mkstemp(prefix=".tacit-tmp-", dir=parent)
    try:
        os.fchmod(fd, mode)
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        fd = -1
        os.replace(tmp, path)
        tmp = ""
        try:
            dir_fd = os.open(parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
            try:
                os.fsync(dir_fd)
            finally:
                os.close(dir_fd)
        except OSError:
            pass  # fsync on directories is not supported everywhere
    finally:
        if fd != -1:
            os.close(fd)
        if tmp and os.path.exists(tmp):
            try:
                os.unlink(tmp)
            except OSError:
                pass


def ensure_private_dir(path: str) -> None:
    os.makedirs(path, mode=0o700, exist_ok=True)
    try:
        os.chmod(path, 0o700)
    except OSError:
        pass
