"""Path containment and safe reads.

There is exactly one path validator. A logical path is either an instance of
LogicalPath or it does not exist. No module concatenates raw strings with the
root; every filesystem effect goes through Root + LogicalPath + authorize().
"""

from __future__ import annotations

import errno
import os
import posixpath
import stat
import unicodedata
from dataclasses import dataclass
from fnmatch import fnmatch
from typing import Iterable, Optional

from .errors import ContainmentError, InputError, ParseError
from .limits import READ_CHUNK, LimitPolicy
from .redact import is_sensitive_path

_SKIP_DIR_NAMES = frozenset({".git", ".hg", ".svn", "node_modules", ".tacit", "__pycache__"})

_ARTIFACT_PATTERNS = (
    "Dockerfile",
    "Dockerfile.*",
    ".github/workflows/*.yml",
    ".github/workflows/*.yaml",
    "package.json",
    "package-lock.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "poetry.lock",
    "Cargo.lock",
    "requirements.txt",
    "requirements-*.txt",
    "Pipfile.lock",
    ".nvmrc",
    ".python-version",
    ".tool-versions",
    ".env.example",
    ".env.sample",
    ".env.dist",
    "config.json",
    "config.*.json",
    "config/**/*.json",
    "flags.json",
    "flags.*.json",
    "flags/**/*.json",
)


@dataclass(frozen=True)
class LogicalPath:
    """A validated, root-relative POSIX path. Cannot be built by accident."""

    parts: tuple[str, ...]

    @property
    def text(self) -> str:
        return "/".join(self.parts)

    @classmethod
    def parse(cls, value: object, policy: Optional[LimitPolicy] = None) -> "LogicalPath":
        lim = policy or LimitPolicy()
        if not isinstance(value, str):
            raise ContainmentError("path must be a string", detail=f"type={type(value).__name__}")
        if not value:
            raise ContainmentError("path must not be empty")
        if len(value) > lim.max_path_length:
            raise ContainmentError("path exceeds length limit", detail=f"length={len(value)}")
        if "\x00" in value:
            raise ContainmentError("path contains NUL byte")
        if "\\" in value:
            raise ContainmentError("path contains backslash separator")
        if value.startswith("/") or value.startswith("//"):
            raise ContainmentError("path must be relative", detail=value[:80])
        if len(value) >= 2 and value[0].isalpha() and value[1] == ":":
            raise ContainmentError("path contains a drive prefix")
        if any(ord(ch) < 32 or ord(ch) == 127 for ch in value):
            raise ContainmentError("path contains a control character")
        # posixpath.normpath is used only to detect suspicious spellings; the
        # authoritative representation is the explicit parts tuple below.
        norm = posixpath.normpath(value)
        if norm == "." or norm.startswith("../") or norm == ".." or norm.startswith("/"):
            raise ContainmentError("path escapes the repository root", detail=value[:80])
        if norm != value:
            raise ContainmentError("path is not in canonical form", detail=value[:80])
        # Compatibility characters such as U+FF0E FULLWIDTH FULL STOP or
        # U+2024 ONE DOT LEADER can normalize to '.' or '/' on some
        # filesystems. A path whose NFKC form differs in a way that changes
        # its structure must not be admitted.
        nfkc = unicodedata.normalize("NFKC", value)
        if nfkc != value and ("/" in nfkc or nfkc.startswith(".") or
                              ".." in nfkc.split("/")):
            raise ContainmentError(
                "path changes structure under Unicode normalization", detail=value[:80]
            )
        parts = tuple(value.split("/"))
        for part in parts:
            if part in ("", ".", ".."):
                raise ContainmentError("path contains an empty or traversal segment", detail=value[:80])
        if len(parts) > lim.max_depth:
            raise ContainmentError("path exceeds depth limit", detail=f"depth={len(parts)}")
        return cls(parts=parts)

    def __str__(self) -> str:  # pragma: no cover - convenience only
        return self.text


class Root:
    """Resolved once. Cannot be reconstructed from repository input."""

    __slots__ = ("path",)

    def __init__(self, value: str) -> None:
        if not isinstance(value, str) or not value:
            raise InputError("repository root must be a non-empty path")
        try:
            resolved = os.path.realpath(value, strict=True)
        except TypeError:  # pragma: no cover - Python < 3.10 fallback
            resolved = os.path.realpath(value)
        except OSError as exc:
            raise InputError("repository root does not resolve", detail=str(exc)) from exc
        if not os.path.isdir(resolved):
            raise InputError("repository root is not a directory", detail=resolved)
        self.path = resolved

    def join(self, logical: LogicalPath) -> str:
        return os.path.join(self.path, *logical.parts)

    def display(self) -> str:
        return self.path


def authorize(root: Root, logical: LogicalPath) -> str:
    """Return an authenticated absolute path. No I/O side effects beyond lstat.

    Every existing ancestor must be a real directory (never a symlink), and the
    final path must be lexically inside the resolved root.
    """
    candidate = root.join(logical)
    try:
        if os.path.commonpath([root.path, candidate]) != root.path:
            raise ContainmentError("path escapes repository root", detail=logical.text[:120])
    except ValueError as exc:
        # Different drives / UNC roots on Windows. Containment failure, not a
        # recoverable parser warning.
        raise ContainmentError("path escapes repository root", detail=str(exc)) from exc

    current = root.path
    for part in logical.parts[:-1]:
        current = os.path.join(current, part)
        try:
            st = os.lstat(current)
        except FileNotFoundError:
            raise InputError("required parent directory is missing", detail=logical.text[:120]) from None
        except OSError as exc:
            raise ContainmentError("cannot inspect parent directory", detail=str(exc)) from exc
        if not stat.S_ISDIR(st.st_mode):
            raise ContainmentError("parent is not a directory", detail=logical.text[:120])
        if stat.S_ISLNK(st.st_mode):
            raise ContainmentError("parent is a symlink", detail=logical.text[:120])
    return candidate


def safe_open_fd(root: Root, logical: LogicalPath) -> int:
    path = authorize(root, logical)
    flags = os.O_RDONLY
    flags |= getattr(os, "O_CLOEXEC", 0)
    nofollow = getattr(os, "O_NOFOLLOW", None)
    if nofollow is None:
        raise ContainmentError("O_NOFOLLOW is unavailable on this platform")
    flags |= nofollow
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        if exc.errno in (errno.ELOOP, errno.EMLINK):
            raise ContainmentError("final path component is a symlink", detail=logical.text[:120]) from exc
        if exc.errno == errno.ENOENT:
            raise InputError("file not found", detail=logical.text[:120]) from exc
        raise InputError("cannot open file", detail=f"{logical.text[:120]}: {exc}") from exc
    st = os.fstat(fd)
    if not stat.S_ISREG(st.st_mode):
        os.close(fd)
        raise ContainmentError("final path component is not a regular file", detail=logical.text[:120])
    return fd


def is_artifact_path(logical: LogicalPath) -> bool:
    text = logical.text
    if is_sensitive_path(text):
        return False
    return any(fnmatch(text, pattern) for pattern in _ARTIFACT_PATTERNS)


def walk_artifacts(root: Root, policy: LimitPolicy) -> tuple[list[LogicalPath], list[dict]]:
    """Iterative, lstat-only traversal. Symlinks are recorded, never followed."""
    found: list[LogicalPath] = []
    unsupported: list[dict] = []
    stack: list[tuple[str, int]] = [(root.path, 0)]
    while stack:
        dir_path, depth = stack.pop()
        policy.check_depth(depth)
        try:
            entries = list(os.scandir(dir_path))
        except OSError as exc:
            raise InputError("cannot list directory", detail=str(exc)) from exc
        entries.sort(key=lambda e: e.name)
        for entry in entries:
            name = entry.name
            rel = os.path.relpath(entry.path, root.path).replace(os.sep, "/")
            try:
                st = os.lstat(entry.path)
            except OSError as exc:
                raise InputError("cannot inspect entry", detail=str(exc)) from exc
            if stat.S_ISLNK(st.st_mode):
                unsupported.append({"path": rel, "kind": "symlink", "action": "skipped"})
                continue
            if stat.S_ISDIR(st.st_mode):
                if name in _SKIP_DIR_NAMES:
                    continue
                if depth + 1 > policy.max_depth:
                    from .errors import ResourceError

                    raise ResourceError("directory depth limit exceeded", detail=rel[:120])
                stack.append((entry.path, depth + 1))
                continue
            if not stat.S_ISREG(st.st_mode):
                unsupported.append({"path": rel, "kind": "special_file", "action": "skipped"})
                continue
            try:
                logical = LogicalPath.parse(rel, policy)
            except ContainmentError:
                unsupported.append({"path": rel, "kind": "invalid_path", "action": "skipped"})
                continue
            if is_artifact_path(logical):
                found.append(logical)
                policy.check_evidence(len(found))
    return sorted(found, key=lambda p: p.text), unsupported


def decode_bytes(data: bytes, logical: str) -> str:
    if data.startswith(b"\xef\xbb\xbf"):
        raise ParseError("UTF-8 BOM is not accepted", detail=logical)
    return data.decode("utf-8", errors="surrogateescape")


class ArtifactStore:
    """Lazily reads allow-listed files through the one safe reader.

    Missing files are recorded as missing, not as errors, unless a probe
    explicitly requires them.
    """

    def __init__(self, root: Root, policy: LimitPolicy) -> None:
        self.root = root
        self.policy = policy
        self._bytes: dict[str, Optional[bytes]] = {}
        self._text: dict[str, Optional[str]] = {}
        self.missing: list[str] = []
        self.errors: list[dict] = []

    def get_bytes(self, logical: LogicalPath) -> Optional[bytes]:
        key = logical.text
        if key in self._bytes:
            return self._bytes[key]
        try:
            fd = safe_open_fd(self.root, logical)
        except InputError as exc:
            if exc.category == "input" and "not found" in exc.message:
                self._bytes[key] = None
                if key not in self.missing:
                    self.missing.append(key)
                return None
            raise
        try:
            st = os.fstat(fd)
            self.policy.check_file(st.st_size, key)
            chunks: list[bytes] = []
            total = 0
            while True:
                chunk = os.read(fd, READ_CHUNK)
                if not chunk:
                    break
                total += len(chunk)
                if total > self.policy.max_file_size:
                    from .errors import ResourceError

                    raise ResourceError("file grew beyond size limit", detail=key)
                chunks.append(chunk)
            data = b"".join(chunks)
        finally:
            os.close(fd)
        self._bytes[key] = data
        return data

    def get_text(self, logical: LogicalPath) -> Optional[str]:
        key = logical.text
        if key in self._text:
            return self._text[key]
        data = self.get_bytes(logical)
        if data is None:
            self._text[key] = None
            return None
        text = decode_bytes(data, key)
        for line in text.splitlines():
            self.policy.check_line(line, key)
        self._text[key] = text
        return text

    def known_paths(self) -> Iterable[str]:
        return sorted(self._bytes.keys())

    def content_fingerprint(self) -> str:
        """Stable digest of exactly the bytes this run observed."""
        import hashlib

        digest = hashlib.sha256()
        for key in sorted(self._bytes):
            data = self._bytes[key]
            digest.update(key.encode("utf-8", "surrogateescape"))
            digest.update(b"\x00")
            if data is not None:
                digest.update(hashlib.sha256(data).digest())
            digest.update(b"\xff")
        return digest.hexdigest()
