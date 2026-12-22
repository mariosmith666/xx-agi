"""Disposable workspace copies, manifests and diffs (Stage 0.4).

The original project is only ever read. Copies are made file by file with
O_NOFOLLOW (a file swapped for a symlink during the copy is refused, not
followed). Symlinks, special files, version-control and cache
directories, and files that commonly hold credentials are not copied;
each exclusion is reported. Size limits bound the copy.
"""
from __future__ import annotations

import difflib
import fnmatch
import hashlib
import os
import stat
import tempfile
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

MAX_FILES = 5000
MAX_TOTAL_BYTES = 100 * 1024 * 1024
MAX_FILE_BYTES = 8 * 1024 * 1024
SKIP_DIRS = frozenset({".git", ".hg", ".svn", "__pycache__", ".venv", "venv", "node_modules",
                       ".tox", ".nox", ".mypy_cache", ".pytest_cache", ".ruff_cache", ".idea",
                       ".eggs", "build", "dist"})
SECRET_PATTERNS = (".env", ".env.*", "*.pem", "*.key", "*.p12", "*.pfx", "id_rsa*", "id_dsa*",
                   "id_ecdsa*", "id_ed25519*", ".netrc", ".pypirc", ".npmrc", "credentials*",
                   "*.kdbx", ".git-credentials", "secrets.*")


class WorkspaceError(Exception):
    """The workspace can't be copied within the limits."""


@dataclass
class Snapshot:
    root: str                         # the copy (or the original, for a manifest of it)
    files: Dict[str, str] = field(default_factory=dict)   # relpath -> sha256
    excluded: List[Tuple[str, str]] = field(default_factory=list)   # (relpath, reason)
    total_bytes: int = 0


def is_secret(name: str) -> bool:
    return any(fnmatch.fnmatchcase(name, p) for p in SECRET_PATTERNS)


def _read_nofollow(path: str, limit: int) -> bytes:
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0))
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise WorkspaceError(f"not a regular file: {path}")
        if st.st_size > limit:
            raise WorkspaceError(f"file over {limit} bytes: {path}")
        chunks, size = [], 0
        while True:
            chunk = os.read(fd, 1 << 20)
            if not chunk:
                break
            size += len(chunk)
            if size > limit:
                raise WorkspaceError(f"file over {limit} bytes: {path}")
            chunks.append(chunk)
        return b"".join(chunks)
    finally:
        os.close(fd)


def scan(root: str, dest: Optional[str] = None) -> Snapshot:
    """Hash every eligible file under `root`; copy it to `dest` if given."""
    snap = Snapshot(dest or root)
    for top, dirs, files in os.walk(root, followlinks=False):
        rel_top = os.path.relpath(top, root)
        keep = []
        for d in sorted(dirs):
            rel = os.path.normpath(os.path.join(rel_top, d))
            full = os.path.join(top, d)
            if os.path.islink(full):
                snap.excluded.append((rel, "symlink"))
            elif d in SKIP_DIRS:
                snap.excluded.append((rel, "skipped directory"))
            else:
                keep.append(d)
                if dest:
                    os.makedirs(os.path.join(dest, rel), mode=0o700, exist_ok=True)
        dirs[:] = keep
        for name in sorted(files):
            rel = os.path.normpath(os.path.join(rel_top, name))
            full = os.path.join(top, name)
            st = os.lstat(full)
            if stat.S_ISLNK(st.st_mode):
                snap.excluded.append((rel, "symlink"))
                continue
            if not stat.S_ISREG(st.st_mode):
                snap.excluded.append((rel, "special file"))
                continue
            if is_secret(name):
                snap.excluded.append((rel, "possible credentials"))
                continue
            if name.endswith((".pyc", ".pyo")):
                snap.excluded.append((rel, "bytecode"))
                continue
            if len(snap.files) >= MAX_FILES:
                raise WorkspaceError(f"workspace has more than {MAX_FILES} files")
            data = _read_nofollow(full, MAX_FILE_BYTES)
            snap.total_bytes += len(data)
            if snap.total_bytes > MAX_TOTAL_BYTES:
                raise WorkspaceError(f"workspace exceeds {MAX_TOTAL_BYTES} bytes")
            snap.files[rel] = hashlib.sha256(data).hexdigest()
            if dest:
                target = os.path.join(dest, rel)
                fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL
                             | getattr(os, "O_NOFOLLOW", 0), 0o600)
                with os.fdopen(fd, "wb") as fh:
                    fh.write(data)
    return snap


def copy_workspace(src: str, parent: Optional[str] = None, prefix: str = "xxagi-ws-") -> Snapshot:
    """Copy `src` into a new private directory. Returns the copy's snapshot
    (its root is the new directory). Removes the partial copy on failure."""
    from ..isolation import _remove_tree

    dest = tempfile.mkdtemp(prefix=prefix, dir=parent)
    try:
        return scan(src, dest)
    except BaseException:
        _remove_tree(dest)
        raise


@dataclass
class Change:
    path: str
    kind: str        # added | modified | deleted


def changes(before: Dict[str, str], after: Dict[str, str]) -> List[Change]:
    out = [Change(p, "added") for p in sorted(set(after) - set(before))]
    out += [Change(p, "deleted") for p in sorted(set(before) - set(after))]
    out += [Change(p, "modified") for p in sorted(set(before) & set(after)) if before[p] != after[p]]
    return sorted(out, key=lambda c: c.path)


def unified_diff(old_root: str, new_root: str, change_list: List[Change],
                 max_bytes: int = 1 << 20) -> Tuple[str, bool]:
    """A reviewable patch (git apply / patch -p1 compatible) of `change_list`.
    Returns (text, truncated)."""
    parts: List[str] = []
    size = 0
    for c in change_list:
        def lines(root: str) -> List[str]:
            p = os.path.join(root, c.path)
            if not os.path.exists(p):
                return []
            data = _read_nofollow(p, MAX_FILE_BYTES)
            try:
                return data.decode("utf-8").splitlines(keepends=True)
            except UnicodeDecodeError:
                return [f"<binary file, sha256 {hashlib.sha256(data).hexdigest()}>\n"]
        a = "/dev/null" if c.kind == "added" else f"a/{c.path}"
        b = "/dev/null" if c.kind == "deleted" else f"b/{c.path}"
        text = "".join(difflib.unified_diff(lines(old_root), lines(new_root), a, b))
        if text and not text.endswith("\n"):
            text += "\n\\ No newline at end of file\n"
        size += len(text.encode("utf-8"))
        if size > max_bytes:
            return "".join(parts), True
        parts.append(text)
    return "".join(parts), False
