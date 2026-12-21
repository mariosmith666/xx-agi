"""Plugin identity and integrity, computed WITHOUT importing plugin code.

Identity of a third-party plugin
--------------------------------
* entry-point name (must be unique among installed entry points),
* entry-point target `module:attribute`,
* distribution `name==version` when the metadata names one,
* fingerprint of the plugin's files (below).

All four are recorded in the trust file when the user approves a plugin,
and re-checked before registration and again before every execution. Any
difference blocks the plugin until it is approved again.

Fingerprint
-----------
The *plugin root* is the top-level package directory of the entry-point
module (or, for a single-file module, the module file plus its manifest).
For namespace packages it's the first regular package on the module's
dotted path. The fingerprint is SHA-256 over a canonical, sorted listing of
every file under the plugin root: relative path and SHA-256 of the
contents, plus symlink targets (which are recorded, not followed).
`__pycache__` directories are excluded, because the worker never reads them
(it runs with a private, empty `pycache_prefix`).

What the fingerprint proves: the files are byte-for-byte the ones present
when the user approved the plugin. What it does NOT prove: who wrote them,
or anything about code outside the plugin root (dependencies, the Python
installation, .pth files). It's an unsigned hash, not a signature.

Manifest
--------
A static JSON file shipped with the plugin. It's read without importing:

* package `pkg/`:        `pkg/xxagi_plugin.json`
* single module `m.py`:  `m.xxagi_plugin.json` next to it

    {"manifest_version": 1, "plugin_api": 1,
     "plugins": {"<entry-point name>": {"capabilities": ["read_root", ...]}, ...}}

Every entry point that resolves to this plugin root must be listed. One
manifest (and one fingerprint) covers all plugins in a package.
"""
from __future__ import annotations

import hashlib
import os
import re
import stat
from dataclasses import dataclass
from importlib import machinery, metadata
from typing import Any, List, Optional, Sequence, Tuple

from .capabilities import CAPABILITIES
from .plugin_config import NAME_RE, ConfigFileError, strict_loads

MANIFEST_NAME = "xxagi_plugin.json"
MANIFEST_SUFFIX = ".xxagi_plugin.json"
MANIFEST_VERSION = 1
SUPPORTED_PLUGIN_API = (1,)
MAX_MANIFEST_BYTES = 64 * 1024
MAX_PLUGIN_FILES = 10_000
MAX_MANIFEST_PLUGINS = 64
MAX_PLUGIN_BYTES = 256 * 1024 * 1024
_IDENT = r"[A-Za-z_][A-Za-z0-9_]*"
ENTRY_POINT_RE = re.compile(rf"^\s*({_IDENT}(?:\.{_IDENT})*)\s*:\s*({_IDENT}(?:\.{_IDENT})*)\s*$")


class IntegrityError(Exception):
    """The plugin's entry point, files or manifest can't be verified."""


@dataclass(frozen=True)
class Manifest:
    name: str
    plugin_api: int
    capabilities: Tuple[str, ...]


@dataclass(frozen=True)
class PluginFiles:
    module: str
    attr: str
    root: str            # plugin root (directory or module file), realpath
    manifest_path: str
    manifest: Manifest
    fingerprint: str     # "sha256:<hex>"
    file_count: int


def parse_entry_point(value: str) -> Tuple[str, str]:
    """`module:attr` -> (module, attr). Extras and other forms are refused."""
    m = ENTRY_POINT_RE.match(value or "")
    if not m:
        raise IntegrityError("entry point must have the form module:attribute "
                             "(dotted identifiers, no extras)")
    return m.group(1), m.group(2)


def search_path(path: Optional[Sequence[str]] = None) -> List[str]:
    """Import path entries used to locate plugins (and given to the worker).

    Drops entries that would make plugin import depend on, or grant read
    access to, the current directory or the user's home: '', '.', the cwd
    itself, '/', and $HOME and its ancestors.
    """
    import sys

    home = os.path.realpath(os.path.expanduser("~"))
    cwd = os.path.realpath(os.getcwd())
    banned = {cwd, os.path.realpath(os.sep), home}
    d = home
    while True:
        banned.add(d)
        parent = os.path.dirname(d)
        if parent == d:
            break
        d = parent
    out: List[str] = []
    for entry in (sys.path if path is None else path):
        if not entry or entry == os.curdir:
            continue
        real = os.path.realpath(entry)
        if real in banned or real in out or not os.path.exists(real):
            continue
        out.append(real)
    return out


# Import-path entries the worker may read in full (V6). Other directory
# entries are listing-only, plus full read on what can be imported from
# them: regular packages (a directory with an __init__ module) and module
# files directly inside. Anything else there (.env, config files, data
# directories, namespace packages, symlinks) is not readable by the plugin.
FULL_READ_DIR_NAMES = ("site-packages", "dist-packages")
MAX_IMPORT_SCAN = 4096   # entries examined per listing-only directory


def import_read_paths(import_path: Sequence[str]) -> Tuple[List[str], List[str]]:
    """Split the worker's import path into (read, list) Landlock paths.

    Full read: zip/egg files on the path, directories named site-packages
    or dist-packages, and the standard library of this interpreter (the
    worker runs the same one). Every other directory is returned in `list`
    (FS_READ_DIR only) and its importable children in `read`. Symlinked
    children are skipped: a rule would follow them to wherever they point."""
    import json  # stdlib, never frozen: locates the standard library directory

    stdlib = os.path.dirname(os.path.dirname(os.path.realpath(json.__file__)))
    suffixes = tuple(machinery.all_suffixes())
    read: List[str] = []
    listing: List[str] = []
    for entry in import_path:
        if (not os.path.isdir(entry) or os.path.basename(entry) in FULL_READ_DIR_NAMES
                or entry == stdlib or entry.startswith(stdlib + os.sep)):
            read.append(entry)
            continue
        listing.append(entry)
        try:
            with os.scandir(entry) as it:
                for n, child in enumerate(it):
                    if n >= MAX_IMPORT_SCAN:
                        break
                    name = child.name
                    if child.is_dir(follow_symlinks=False):
                        if name.isidentifier() and any(
                                os.path.isfile(os.path.join(child.path, "__init__" + suffix))
                                for suffix in suffixes):
                            read.append(child.path)
                    elif child.is_file(follow_symlinks=False):
                        if name.split(".", 1)[0].isidentifier() and name.endswith(suffixes):
                            read.append(child.path)
        except OSError:
            pass   # unreadable here: nothing in it is granted beyond listing
    return read, listing


def _spec_file(spec: Optional[machinery.ModuleSpec]) -> Optional[str]:
    if spec is None or spec.origin in (None, "built-in", "frozen") or not spec.has_location:
        return None
    return spec.origin


def locate(module: str, path: Sequence[str]) -> str:
    """Return the plugin root for `module` without executing any code.

    Uses importlib.machinery.PathFinder directly (no parent-package import,
    unlike importlib.util.find_spec). Only plain source, bytecode and
    extension files on the filesystem are accepted; zip imports, built-in
    and frozen modules are refused.
    """
    parts = module.split(".")
    locations: Optional[List[str]] = list(path)
    root: Optional[str] = None
    for i in range(len(parts)):
        name = ".".join(parts[: i + 1])
        spec = machinery.PathFinder.find_spec(name, locations)
        if spec is None:
            raise IntegrityError(f"module {module!r} not found on the import path")
        loader = spec.loader
        if loader is not None and not isinstance(
                loader, (machinery.SourceFileLoader, machinery.SourcelessFileLoader,
                         machinery.ExtensionFileLoader)):
            raise IntegrityError(f"module {name!r} is not a plain file on disk "
                                 f"({type(loader).__name__}); unsupported")
        origin = _spec_file(spec)
        is_pkg = spec.submodule_search_locations is not None
        if root is None and origin is not None:
            # First regular (non-namespace) package or module on the path.
            root = os.path.dirname(origin) if is_pkg else origin
        if i < len(parts) - 1:
            if not is_pkg:
                raise IntegrityError(f"{name!r} is not a package")
            locations = list(spec.submodule_search_locations)
    if root is None:
        raise IntegrityError(f"module {module!r} has no file location (namespace only)")
    return os.path.realpath(root)


def manifest_path_for(root: str) -> str:
    if os.path.isdir(root):
        return os.path.join(root, MANIFEST_NAME)
    base = os.path.basename(root).split(".", 1)[0]
    return os.path.join(os.path.dirname(root), base + MANIFEST_SUFFIX)


def _read_small(path: str, limit: int) -> bytes:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0) \
        | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(path, flags)
    except FileNotFoundError:
        raise IntegrityError(f"manifest {os.path.basename(path)} not found next to the plugin") from None
    except OSError as exc:
        raise IntegrityError(f"manifest cannot be opened ({exc.strerror}; symlinks are refused)") from None
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise IntegrityError("manifest is not a regular file")
        data = os.read(fd, limit + 1)
    finally:
        os.close(fd)
    if len(data) > limit:
        raise IntegrityError(f"manifest exceeds {limit} bytes")
    return data


def parse_manifest(data: bytes, expected_name: str) -> Manifest:
    """Validate a manifest and return the entry for `expected_name`."""
    try:
        obj = strict_loads(data.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError, ConfigFileError) as exc:
        raise IntegrityError(f"manifest is not valid JSON: {str(exc)[:200]}") from None
    if type(obj) is not dict:
        raise IntegrityError("manifest must be a JSON object")
    fields = {"manifest_version", "plugin_api", "plugins"}
    if set(obj) != fields:
        missing, extra = fields - set(obj), set(obj) - fields
        raise IntegrityError("manifest " + (f"is missing {', '.join(sorted(missing))}" if missing
                                            else f"has unknown field(s) "
                                                 f"{', '.join(sorted(map(str, extra)))[:200]}"))
    if type(obj["manifest_version"]) is not int or obj["manifest_version"] != MANIFEST_VERSION:
        raise IntegrityError(f"unsupported manifest_version {repr(obj['manifest_version'])[:20]} "
                             f"(supported: {MANIFEST_VERSION})")
    if type(obj["plugin_api"]) is not int or obj["plugin_api"] not in SUPPORTED_PLUGIN_API:
        raise IntegrityError(f"unsupported plugin_api {repr(obj['plugin_api'])[:20]} "
                             f"(supported: {', '.join(map(str, SUPPORTED_PLUGIN_API))})")
    plugins = obj["plugins"]
    if type(plugins) is not dict or not 0 < len(plugins) <= MAX_MANIFEST_PLUGINS:
        raise IntegrityError(f"manifest plugins must be an object with 1 to "
                             f"{MAX_MANIFEST_PLUGINS} entries")
    for name, entry in plugins.items():
        if not NAME_RE.match(name):
            raise IntegrityError(f"manifest lists an invalid plugin name {name[:40]!r}")
        if type(entry) is not dict or set(entry) != {"capabilities"}:
            raise IntegrityError(f"manifest entry {name!r} must have exactly: capabilities")
        caps = entry["capabilities"]
        if type(caps) is not list or any(type(c) is not str for c in caps):
            raise IntegrityError(f"manifest capabilities of {name!r} must be a list of strings")
        if len(set(caps)) != len(caps):
            raise IntegrityError(f"manifest capabilities of {name!r} contain duplicates")
        unknown = sorted(set(caps) - set(CAPABILITIES))
        if unknown:
            raise IntegrityError(f"manifest declares unknown capability {unknown[0][:64]!r}")
    if expected_name not in plugins:
        raise IntegrityError(f"manifest does not list plugin {expected_name!r}")
    return Manifest(expected_name, obj["plugin_api"],
                    tuple(sorted(plugins[expected_name]["capabilities"])))


def _hash_file(path: str) -> str:
    h = hashlib.sha256()
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
                 | getattr(os, "O_NONBLOCK", 0))
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise IntegrityError("plugin contains a special file")
        while True:
            chunk = os.read(fd, 1 << 16)
            if not chunk:
                break
            h.update(chunk)
    finally:
        os.close(fd)
    return h.hexdigest()


def fingerprint(root: str, extra_files: Sequence[str] = ()) -> Tuple[str, int]:
    """SHA-256 over every file of the plugin root. Returns (digest, file count)."""
    entries: List[Tuple[str, str, str]] = []
    total = 0

    def add_file(path: str, rel: str) -> None:
        nonlocal total
        st = os.lstat(path)
        if stat.S_ISLNK(st.st_mode):
            entries.append(("L", rel, os.readlink(path)))
        elif stat.S_ISREG(st.st_mode):
            total += st.st_size
            if total > MAX_PLUGIN_BYTES:
                raise IntegrityError(f"plugin files exceed {MAX_PLUGIN_BYTES} bytes")
            entries.append(("F", rel, _hash_file(path)))
        else:
            raise IntegrityError(f"plugin contains a special file: {rel[:200]}")
        if len(entries) > MAX_PLUGIN_FILES:
            raise IntegrityError(f"plugin has more than {MAX_PLUGIN_FILES} files")

    try:
        if os.path.isdir(root):
            for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
                keep = []
                for d in sorted(dirnames):
                    full = os.path.join(dirpath, d)
                    if d == "__pycache__":
                        continue
                    if os.path.islink(full):  # recorded, never followed
                        add_file(full, os.path.relpath(full, root))
                    else:
                        keep.append(d)
                dirnames[:] = keep
                for f in sorted(filenames):
                    full = os.path.join(dirpath, f)
                    add_file(full, os.path.relpath(full, root))
            kind = "dir"
        else:
            add_file(root, os.path.basename(root))
            for extra in extra_files:
                add_file(extra, os.path.basename(extra))
            kind = "module"
    except OSError as exc:
        raise IntegrityError(f"plugin files cannot be read: {type(exc).__name__}: {exc.strerror}") from None
    h = hashlib.sha256(f"xxagi-fingerprint-v1\n{kind}\n".encode())
    for typ, rel, digest in sorted(entries):
        h.update(f"{typ}\0{rel}\0{digest}\n".encode("utf-8", "surrogateescape"))
    return "sha256:" + h.hexdigest(), len(entries)


def inspect_files(name: str, value: str, path: Sequence[str]) -> PluginFiles:
    module, attr = parse_entry_point(value)
    root = locate(module, path)
    mpath = manifest_path_for(root)
    manifest = parse_manifest(_read_small(mpath, MAX_MANIFEST_BYTES), name)
    digest, count = fingerprint(root, () if os.path.isdir(root) else (mpath,))
    return PluginFiles(module, attr, root, mpath, manifest, digest, count)


def distribution_of(ep: Any, group: str) -> Optional[str]:
    """`name==version` of the distribution providing `ep`, if known.

    Python 3.10+ sets `ep.dist`. On 3.9 the installed distributions are
    searched for an identical entry point.
    """
    dist = getattr(ep, "dist", None)
    if dist is None and not hasattr(ep, "dist"):
        try:
            for d in metadata.distributions():
                for e in d.entry_points:
                    if e.group == group and e.name == ep.name and e.value == ep.value:
                        dist = d
                        break
                if dist is not None:
                    break
        except Exception:  # broken metadata: identity unknown
            return None
    if dist is None:
        return None
    try:
        name = dist.metadata["Name"] if hasattr(dist, "metadata") else getattr(dist, "name", None)
    except Exception:
        name = None
    name = name or getattr(dist, "name", None)
    version = getattr(dist, "version", None)
    if not isinstance(name, str):
        return None
    return f"{name}=={version}" if isinstance(version, str) else name
