"""Trust file, plugin failure state and audit log.

All three live in one per-user directory:

    $XXAGI_CONFIG_DIR, else $XDG_CONFIG_HOME/xxagi, else ~/.config/xxagi

* `plugins.json`: trust decisions, written by `xx plugins trust|disable|
  revoke`. A plugin is trusted only by a valid record here. Plugin
  metadata never grants trust.
* `plugin_state.json`: consecutive failure counts and quarantine flags.
* `audit.log`: one JSON object per line for every trust decision and every
  quarantine.

Fail-closed rules: a trust file that is malformed, has unknown fields or
duplicate keys, is too large, is a symlink, or (on POSIX) is not owned by the
current user or is writable by group or others is ignored *as a whole*, so
no plugin is trusted. An invalid state file blocks every plugin until
`xx plugins reset --all`.
"""
from __future__ import annotations

import json
import os
import re
import stat
import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

from .capabilities import CAPABILITIES, NETWORK, WRITE_OUTPUT

CONFIG_ENV = "XXAGI_CONFIG_DIR"
TRUST_FILE = "plugins.json"
STATE_FILE = "plugin_state.json"
AUDIT_FILE = "audit.log"
TRUST_FORMAT, STATE_FORMAT, FORMAT_VERSION = "xxagi-trust", "xxagi-plugin-state", 1
MAX_CONFIG_BYTES = 1 << 20
MAX_AUDIT_BYTES = 1 << 20
NAME_RE = re.compile(r"^[a-z][a-z0-9_-]{0,31}$")
FINGERPRINT_RE = re.compile(r"^sha256:[0-9a-f]{64}$")

FAILURE_THRESHOLD = 3  # consecutive failures before quarantine
DEFAULT_TIMEOUT, MIN_TIMEOUT, MAX_TIMEOUT = 30, 1, 600
DEFAULT_MEMORY_MB, MIN_MEMORY_MB, MAX_MEMORY_MB = 512, 128, 8192
MAX_PORTS = 32
DECISIONS = ("trusted", "disabled")
ENFORCEMENT_MODES = ("required", "best_effort")


class ConfigFileError(Exception):
    """A trust or state file is unreadable, insecure or invalid."""


def config_dir(environ: Optional[Dict[str, str]] = None) -> str:
    env = os.environ if environ is None else environ
    if env.get(CONFIG_ENV):
        return os.path.abspath(env[CONFIG_ENV])
    base = env.get("XDG_CONFIG_HOME") or os.path.join(os.path.expanduser("~"), ".config")
    return os.path.join(os.path.abspath(base), "xxagi")


def now_utc() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


# --------------------------------------------------------------------------- I/O

def _no_duplicates(pairs: List[Tuple[str, Any]]) -> Dict[str, Any]:
    out: Dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise ValueError(f"duplicate key {key!r}")
        out[key] = value
    return out


def _reject_constant(name: str) -> Any:
    raise ValueError(f"invalid JSON constant {name}")


MAX_INT_DIGITS = 1300  # > 4096 bits; bounds int parsing (quadratic on Python < 3.11)


def _bounded_int(text: str) -> int:
    if len(text) > MAX_INT_DIGITS:
        raise ValueError(f"integer literal longer than {MAX_INT_DIGITS} digits")
    return int(text)


def strict_loads(text: str) -> Any:
    """json.loads that rejects duplicate keys, NaN/Infinity and huge integers."""
    return json.loads(text, object_pairs_hook=_no_duplicates, parse_constant=_reject_constant,
                      parse_int=_bounded_int)


def _check_secure(st: os.stat_result, what: str) -> None:
    if os.name != "posix":
        return
    if st.st_uid != os.geteuid():
        raise ConfigFileError(f"{what} is not owned by the current user")
    if st.st_mode & 0o022:
        raise ConfigFileError(f"{what} is writable by group or others")


def read_config_file(path: str) -> Optional[Any]:
    """Parse a config file securely. None if it doesn't exist."""
    directory = os.path.dirname(path)
    try:
        dst = os.stat(directory)
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise ConfigFileError(f"cannot access {os.path.basename(directory)}: {exc.strerror}") from None
    _check_secure(dst, "the configuration directory")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0) \
        | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(path, flags)
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise ConfigFileError(f"{os.path.basename(path)} cannot be opened "
                              f"({exc.strerror}; symlinks are refused)") from None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ConfigFileError(f"{os.path.basename(path)} is not a regular file")
        _check_secure(st, os.path.basename(path))
        data = os.read(fd, MAX_CONFIG_BYTES + 1)
    finally:
        os.close(fd)
    if len(data) > MAX_CONFIG_BYTES:
        raise ConfigFileError(f"{os.path.basename(path)} exceeds {MAX_CONFIG_BYTES} bytes")
    try:
        return strict_loads(data.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError) as exc:
        raise ConfigFileError(f"{os.path.basename(path)} is not valid JSON: {exc}") from None


def _ensure_dir(directory: str) -> None:
    os.makedirs(directory, mode=0o700, exist_ok=True)
    _check_secure(os.stat(directory), "the configuration directory")


def write_config_file(path: str, obj: Any) -> None:
    """Atomically replace `path` with `obj` as JSON, mode 0600."""
    directory = os.path.dirname(path)
    _ensure_dir(directory)
    tmp = f"{path}.{os.getpid()}.tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_CLOEXEC", 0), 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(obj, fh, indent=2, sort_keys=True, allow_nan=False)
            fh.write("\n")
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def audit(directory: str, action: str, plugin: str, detail: Dict[str, Any]) -> Optional[str]:
    """Append one audit record. Returns an error message instead of raising."""
    try:
        _ensure_dir(directory)
        path = os.path.join(directory, AUDIT_FILE)
        try:
            if os.lstat(path).st_size > MAX_AUDIT_BYTES:
                os.replace(path, path + ".1")
        except FileNotFoundError:
            pass
        line = json.dumps({"time": now_utc(), "action": action, "plugin": plugin, **detail},
                          sort_keys=True, ensure_ascii=True, allow_nan=False) + "\n"
        fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT
                     | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0), 0o600)
        try:
            os.write(fd, line.encode("ascii"))
        finally:
            os.close(fd)
        return None
    except (OSError, ConfigFileError, ValueError) as exc:
        return f"audit log not written: {exc}"


# -------------------------------------------------------------------- trust file

@dataclass(frozen=True)
class TrustRecord:
    name: str
    decision: str  # trusted | disabled
    approved_at: str
    entry_point: str = ""
    distribution: Optional[str] = None
    fingerprint: str = ""
    grants: Tuple[str, ...] = ()
    timeout_seconds: int = DEFAULT_TIMEOUT
    memory_mb: int = DEFAULT_MEMORY_MB
    output_dir: Optional[str] = None
    network_ports: Tuple[int, ...] = ()
    enforcement: str = "required"

    def to_json(self) -> Dict[str, Any]:
        if self.decision == "disabled":
            return {"decision": "disabled", "approved_at": self.approved_at}
        return {
            "decision": "trusted", "approved_at": self.approved_at,
            "entry_point": self.entry_point, "distribution": self.distribution,
            "fingerprint": self.fingerprint, "grants": sorted(self.grants),
            "limits": {"timeout_seconds": self.timeout_seconds, "memory_mb": self.memory_mb},
            "output_dir": self.output_dir, "network_ports": sorted(self.network_ports),
            "enforcement": self.enforcement,
        }


@dataclass
class TrustConfig:
    path: str
    records: Dict[str, TrustRecord] = field(default_factory=dict)
    error: Optional[str] = None  # set when the file was ignored (fail closed)

    def to_json(self) -> Dict[str, Any]:
        return {"format": TRUST_FORMAT, "version": FORMAT_VERSION,
                "plugins": {n: r.to_json() for n, r in sorted(self.records.items())}}


def _int_in(value: Any, lo: int, hi: int, what: str) -> int:
    if type(value) is not int or not lo <= value <= hi:
        raise ValueError(f"{what} must be an integer from {lo} to {hi}")
    return value


def _keys(obj: Any, required: set, optional: set, what: str) -> Dict[str, Any]:
    if type(obj) is not dict:
        raise ValueError(f"{what} must be an object")
    missing = required - set(obj)
    unknown = set(obj) - required - optional
    if missing:
        raise ValueError(f"{what} is missing {', '.join(sorted(missing))}")
    if unknown:
        raise ValueError(f"{what} has unknown field(s) {', '.join(sorted(unknown))}")
    return obj


def parse_record(name: str, obj: Any) -> TrustRecord:
    what = f"plugin {name!r}"
    if not NAME_RE.match(name):
        raise ValueError(f"{what}: invalid plugin name")
    if type(obj) is not dict or obj.get("decision") not in DECISIONS:
        raise ValueError(f"{what}: decision must be one of {', '.join(DECISIONS)}")
    if type(obj.get("approved_at")) is not str:
        raise ValueError(f"{what}: approved_at must be a string")
    if obj["decision"] == "disabled":
        _keys(obj, {"decision", "approved_at"}, set(), what)
        return TrustRecord(name, "disabled", obj["approved_at"])
    _keys(obj, {"decision", "approved_at", "entry_point", "distribution", "fingerprint", "grants",
                "limits", "output_dir", "network_ports", "enforcement"}, set(), what)
    if type(obj["entry_point"]) is not str or not obj["entry_point"]:
        raise ValueError(f"{what}: entry_point must be a non-empty string")
    if obj["distribution"] is not None and type(obj["distribution"]) is not str:
        raise ValueError(f"{what}: distribution must be a string or null")
    if type(obj["fingerprint"]) is not str or not FINGERPRINT_RE.match(obj["fingerprint"]):
        raise ValueError(f"{what}: fingerprint must look like sha256:<64 hex digits>")
    grants = obj["grants"]
    if type(grants) is not list or any(type(g) is not str for g in grants):
        raise ValueError(f"{what}: grants must be a list of strings")
    if len(set(grants)) != len(grants):
        raise ValueError(f"{what}: grants contains duplicates")
    unknown = sorted(set(grants) - set(CAPABILITIES))
    if unknown:
        raise ValueError(f"{what}: unknown capability {unknown[0]!r}")
    limits = _keys(obj["limits"], {"timeout_seconds", "memory_mb"}, set(), f"{what} limits")
    timeout = _int_in(limits["timeout_seconds"], MIN_TIMEOUT, MAX_TIMEOUT, f"{what}: timeout_seconds")
    memory = _int_in(limits["memory_mb"], MIN_MEMORY_MB, MAX_MEMORY_MB, f"{what}: memory_mb")
    out_dir = obj["output_dir"]
    if WRITE_OUTPUT in grants:
        if type(out_dir) is not str or not os.path.isabs(out_dir):
            raise ValueError(f"{what}: write_output needs an absolute output_dir")
    elif out_dir is not None:
        raise ValueError(f"{what}: output_dir is set but write_output is not granted")
    ports = obj["network_ports"]
    if type(ports) is not list or len(ports) > MAX_PORTS:
        raise ValueError(f"{what}: network_ports must be a list of at most {MAX_PORTS} ports")
    for p in ports:
        _int_in(p, 1, 65535, f"{what}: network port")
    if len(set(ports)) != len(ports):
        raise ValueError(f"{what}: network_ports contains duplicates")
    if NETWORK in grants and not ports:
        raise ValueError(f"{what}: network is granted but network_ports is empty")
    if NETWORK not in grants and ports:
        raise ValueError(f"{what}: network_ports is set but network is not granted")
    if obj["enforcement"] not in ENFORCEMENT_MODES:
        raise ValueError(f"{what}: enforcement must be one of {', '.join(ENFORCEMENT_MODES)}")
    return TrustRecord(name, "trusted", obj["approved_at"], obj["entry_point"], obj["distribution"],
                       obj["fingerprint"], tuple(sorted(grants)), timeout, memory, out_dir,
                       tuple(sorted(ports)), obj["enforcement"])


def load_trust(directory: Optional[str] = None) -> TrustConfig:
    directory = directory or config_dir()
    cfg = TrustConfig(os.path.join(directory, TRUST_FILE))
    try:
        raw = read_config_file(cfg.path)
        if raw is None:
            return cfg
        top = _keys(raw, {"format", "version", "plugins"}, set(), "trust file")
        if top["format"] != TRUST_FORMAT or top["version"] != FORMAT_VERSION:
            raise ValueError(f"unsupported trust file format (expected {TRUST_FORMAT} "
                             f"version {FORMAT_VERSION})")
        if type(top["plugins"]) is not dict:
            raise ValueError("plugins must be an object")
        cfg.records = {n: parse_record(n, r) for n, r in top["plugins"].items()}
    except (ConfigFileError, ValueError) as exc:
        cfg.records = {}
        cfg.error = f"trust file ignored, no plugin is trusted: {exc}"
    return cfg


def save_trust(cfg: TrustConfig) -> None:
    write_config_file(cfg.path, cfg.to_json())


# -------------------------------------------------------------------- state file

@dataclass
class PluginState:
    fingerprint: str = ""
    consecutive_failures: int = 0
    quarantined: bool = False
    last_failure: str = ""
    updated_at: str = ""


@dataclass
class StateStore:
    path: str
    plugins: Dict[str, PluginState] = field(default_factory=dict)
    error: Optional[str] = None  # set when the file is invalid: every plugin is blocked

    def get(self, name: str, fingerprint: str) -> PluginState:
        st = self.plugins.get(name)
        if st is None or st.fingerprint != fingerprint:
            return PluginState(fingerprint=fingerprint)  # new code starts with a clean record
        return st

    def to_json(self) -> Dict[str, Any]:
        return {"format": STATE_FORMAT, "version": FORMAT_VERSION,
                "plugins": {n: s.__dict__ for n, s in sorted(self.plugins.items())}}


def load_state(directory: Optional[str] = None) -> StateStore:
    directory = directory or config_dir()
    store = StateStore(os.path.join(directory, STATE_FILE))
    try:
        raw = read_config_file(store.path)
        if raw is None:
            return store
        top = _keys(raw, {"format", "version", "plugins"}, set(), "state file")
        if top["format"] != STATE_FORMAT or top["version"] != FORMAT_VERSION:
            raise ValueError("unsupported state file format")
        if type(top["plugins"]) is not dict:
            raise ValueError("plugins must be an object")
        for name, entry in top["plugins"].items():
            e = _keys(entry, {"fingerprint", "consecutive_failures", "quarantined", "last_failure",
                              "updated_at"}, set(), f"state for {name!r}")
            if (type(e["fingerprint"]) is not str or type(e["quarantined"]) is not bool
                    or type(e["last_failure"]) is not str or type(e["updated_at"]) is not str):
                raise ValueError(f"state for {name!r} has a field of the wrong type")
            _int_in(e["consecutive_failures"], 0, 1_000_000, f"state for {name!r}: failures")
            store.plugins[name] = PluginState(**e)
    except (ConfigFileError, ValueError) as exc:
        store.plugins = {}
        store.error = (f"plugin state file is invalid, every plugin is blocked: {exc}; "
                       f"run `xx plugins reset --all`")
    return store


def save_state(store: StateStore) -> None:
    write_config_file(store.path, store.to_json())
