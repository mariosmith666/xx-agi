"""Bounded, symlink-aware file discovery and reading under one search root.

Policy
------
* The root is resolved once with realpath. Discovery never leaves it.
* symlinks="skip" (default): symbolic links are never followed, opened or
  resolved; each one is counted in `skipped["symlink"]`.
* symlinks="inside": a link is followed only if its fully resolved target is
  inside the root. Links that resolve outside are refused and reported as
  warnings. Directory loops are detected by (st_dev, st_ino).
* Only regular files are read. FIFOs, sockets and devices are skipped, so a
  named pipe cannot block the scan.
* Files are opened with O_NOFOLLOW (where the OS has it), then checked with
  fstat on the open descriptor, so a file swapped for a symlink after
  discovery is refused rather than followed.
* On Linux, the open descriptor's real location (/proc/self/fd) is checked
  against the root after opening, which also defeats a *directory* swapped
  for a symlink between discovery and open. Other platforms lack this
  post-open check (documented residual risk).
* Unreadable or vanished paths are recorded in `errors`, never silently dropped.
"""
from __future__ import annotations

import os
import stat
from dataclasses import dataclass, field
from typing import Dict, Iterator, List, Optional, Set, Tuple

SKIP_DIRS = frozenset({".git", ".hg", ".svn", "node_modules", "__pycache__", ".venv", "venv"})
MAX_FILE_BYTES = 2_000_000
BINARY_SNIFF_BYTES = 8192
MAX_RECORDED_ERRORS = 100

_OPEN_FLAGS = (os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
               | getattr(os, "O_BINARY", 0) | getattr(os, "O_CLOEXEC", 0))


_PROC_FD = "/proc/self/fd"
HAS_POST_OPEN_CHECK = os.path.isdir(_PROC_FD)


class OutsideRoot(OSError):
    """An opened file turned out to live outside the search root."""

    def __init__(self, path: str):
        super().__init__(0, "resolved outside the search root (refused)", path)


class SkipFile(Exception):
    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


@dataclass
class ScanReport:
    files_scanned: int = 0
    skipped: Dict[str, int] = field(default_factory=dict)
    errors: List[Dict[str, str]] = field(default_factory=list)
    errors_total: int = 0
    escapes: List[str] = field(default_factory=list)  # symlinks pointing outside root

    def skip(self, reason: str) -> None:
        self.skipped[reason] = self.skipped.get(reason, 0) + 1

    def error(self, rel: str, exc: BaseException) -> None:
        self.errors_total += 1
        if len(self.errors) < MAX_RECORDED_ERRORS:
            msg = exc.strerror if isinstance(exc, OSError) and exc.strerror else str(exc)
            self.errors.append({"path": rel, "error": f"{type(exc).__name__}: {msg}"})


def resolve_root(root: str) -> str:
    real = os.path.realpath(root)
    if not os.path.isdir(real):
        raise NotADirectoryError(root)
    return real


def is_within(path: str, root_real: str) -> bool:
    path = os.path.normcase(path)
    root_real = os.path.normcase(root_real)
    try:
        return os.path.commonpath([path, root_real]) == root_real
    except ValueError:  # different drives on Windows
        return False


def iter_files(root_real: str, report: ScanReport, symlinks: str = "skip") -> Iterator[Tuple[str, str]]:
    """Yield (relative display path, path to open) for regular files under root.

    Order is deterministic: within a directory, files by name, then
    subdirectories by name, depth-first.
    """
    if symlinks not in ("skip", "inside"):
        raise ValueError(f"unknown symlink policy {symlinks!r}")
    try:
        st = os.stat(root_real)
        visited: Set[Tuple[int, int]] = {(st.st_dev, st.st_ino)}
    except OSError as exc:
        report.error(".", exc)
        return
    stack: List[Tuple[str, str]] = [(root_real, "")]  # (real dir, logical rel path)

    while stack:
        real_dir, rel_dir = stack.pop()
        try:
            with os.scandir(real_dir) as it:
                entries = sorted(it, key=lambda e: e.name)
        except OSError as exc:
            report.error(rel_dir or ".", exc)
            continue

        subdirs: List[Tuple[str, str]] = []
        for entry in entries:
            rel = os.path.join(rel_dir, entry.name) if rel_dir else entry.name
            try:
                if entry.is_symlink():
                    if symlinks == "skip":
                        report.skip("symlink")
                        continue
                    target = os.path.realpath(entry.path)
                    if not is_within(target, root_real):
                        report.skip("symlink_outside_root")
                        report.escapes.append(rel)
                        continue
                    tst = os.stat(target)
                    if stat.S_ISDIR(tst.st_mode):
                        key = (tst.st_dev, tst.st_ino)
                        if key in visited:
                            report.skip("symlink_loop")
                        elif entry.name in SKIP_DIRS:
                            report.skip("excluded_dir")
                        else:
                            visited.add(key)
                            subdirs.append((target, rel))
                    elif stat.S_ISREG(tst.st_mode):
                        yield rel, target
                    else:
                        report.skip("special_file")
                elif entry.is_dir(follow_symlinks=False):
                    if entry.name in SKIP_DIRS:
                        report.skip("excluded_dir")
                        continue
                    dst = entry.stat(follow_symlinks=False)
                    key = (dst.st_dev, dst.st_ino)
                    if key in visited:
                        report.skip("dir_loop")
                        continue
                    visited.add(key)
                    subdirs.append((entry.path, rel))
                elif entry.is_file(follow_symlinks=False):
                    yield rel, entry.path
                else:
                    report.skip("special_file")
            except OSError as exc:  # vanished or unreadable during discovery
                report.error(rel, exc)

        stack.extend(reversed(subdirs))


def read_text(path: str, max_bytes: int = MAX_FILE_BYTES, root_real: Optional[str] = None) -> str:
    """Read a regular text file without following a final-component symlink.

    Raises SkipFile for non-regular, oversized or binary files, OutsideRoot if
    (on Linux) the opened file is not under `root_real`, and OSError for files
    that cannot be opened or read.
    """
    fd = os.open(path, _OPEN_FLAGS)
    try:
        if root_real is not None and HAS_POST_OPEN_CHECK:
            try:
                actual = os.readlink(f"{_PROC_FD}/{fd}")
            except OSError:
                actual = None
            if actual is not None and not is_within(actual, root_real):
                raise OutsideRoot(path)
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise SkipFile("special_file")
        if st.st_size > max_bytes:
            raise SkipFile("too_large")
        chunks: List[bytes] = []
        remaining = max_bytes + 1
        while remaining > 0:
            chunk = os.read(fd, min(remaining, 1 << 16))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
    finally:
        os.close(fd)
    data = b"".join(chunks)
    if len(data) > max_bytes:  # grew after fstat
        raise SkipFile("too_large")
    if b"\0" in data[:BINARY_SNIFF_BYTES]:
        raise SkipFile("binary")
    return data.decode("utf-8", errors="replace")

