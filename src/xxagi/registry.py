"""Agent registry: built-in agents plus third-party plugins (Stage 0.3 trust model).

Trust levels (see docs/SECURITY_MODEL.md and docs/PLUGINS.md)
-------------------------------------------------------------
* built-in    agents shipped in `xxagi.agents`; run in-process.
* trusted     approved in the trust file with a pinned identity, fingerprint
              and capability grants; run ONLY in a restricted worker process.
* untrusted   discovered but not approved; never imported or executed.
* disabled    explicitly disabled in the trust file; never imported.
Problem states: rejected (identity, manifest, integrity or grant checks
failed), quarantined (repeated failures), failed (code failed to load),
missing (approved but not installed).

Checks
------
1. Static (every invocation, no plugin code runs): unique valid name, no
   built-in conflict, valid trust record, entry point, distribution and
   fingerprint unchanged since approval, manifest valid, grants identical to
   declared capabilities, not quarantined.
2. Registration (when the plugin is listed or first used): `describe` in a
   worker; the class interface and options are validated in this process.
3. Execution (every run): the static checks are repeated against freshly
   read trust and state files and freshly hashed files, then `run` executes
   in a new worker. The reply is validated in this process.

The CLI process never imports third-party plugin code.
"""
from __future__ import annotations

import os
import tempfile
from dataclasses import dataclass, field
from importlib import metadata
from typing import Any, Callable, Dict, Iterable, List, Optional, Tuple

from . import isolation, plugin_config as pc
from .agent import (NAME_RE, Agent, AgentError, AgentFailure, Context, Result, validate_agent_class,
                    validate_result)
from .capabilities import NETWORK, READ_ROOT, TEMP_STORAGE, WRITE_OUTPUT
from .integrity import IntegrityError, PluginFiles, distribution_of, import_read_paths, inspect_files, \
    parse_entry_point, search_path
from .options import KEY_RE, ChoiceOption, IntOption, Option
from .sanitize import safe_text
from .strictjson import clip, describe_exception

GROUP = "xxagi.agents"
TRUST_ENV = "XXAGI_TRUSTED_PLUGINS"  # Stage 0.2 trust variable: no longer grants trust
MAX_DESCRIPTION_CHARS = 1000
MAX_OPTIONS = 32
MAX_CHOICES = 64
COUNTED_FAILURES = ("init", "exception", "contract", "timeout", "crash", "protocol")


def _entry_points(group: str) -> List[metadata.EntryPoint]:
    """`importlib.metadata.entry_points` for one group on Python 3.9 through 3.13.

    3.9 returns a dict of group -> list and rejects the `group=` keyword;
    3.10/3.11 return SelectableGroups; 3.12+ return EntryPoints with select().
    """
    eps = metadata.entry_points()
    if hasattr(eps, "select"):
        return list(eps.select(group=group))
    return list(eps.get(group, ()))  # Python 3.9


def trusted_from_env(environ: Optional[Dict[str, str]] = None) -> set:
    """Names in the legacy XXAGI_TRUSTED_PLUGINS variable (Stage 0.2).

    Since Stage 0.3 this only drives a migration warning; it grants nothing.
    """
    raw = (environ if environ is not None else os.environ).get(TRUST_ENV, "")
    return {part.strip() for part in raw.split(",") if part.strip()}


@dataclass
class PluginStatus:
    name: str
    target: str
    distribution: str
    status: str  # untrusted | disabled | rejected | quarantined | trusted | ready | failed | missing
    detail: str = ""
    approved: bool = False  # a "trusted" decision exists for this name


@dataclass
class PluginEntry:
    """A plugin that passed the static checks."""
    name: str
    ep: Any
    files: PluginFiles
    distribution: Optional[str]
    record: pc.TrustRecord


def verify(name: str, ep: Any, record: pc.TrustRecord, state: pc.StateStore,
           import_path: List[str]) -> Tuple[str, str, Optional[PluginEntry]]:
    """Static trust check of one approved plugin. Runs no plugin code.

    Returns (status, detail, entry); entry is set only if status is "trusted".
    """
    reapprove = f"; review it, then re-approve with `xx plugins trust {name}`"
    try:
        files = inspect_files(name, ep.value, import_path)
    except IntegrityError as exc:
        return "rejected", str(exc), None
    target = f"{files.module}:{files.attr}"
    if target != record.entry_point:
        return "rejected", (f"entry point changed since approval ({clip(record.entry_point, 200)} "
                            f"-> {clip(target, 200)}){reapprove}"), None
    dist = distribution_of(ep, GROUP)
    if dist != record.distribution:
        return "rejected", (f"distribution changed since approval ({record.distribution} -> "
                            f"{dist}){reapprove}"), None
    if files.fingerprint != record.fingerprint:
        return "rejected", f"plugin files changed since approval (fingerprint differs){reapprove}", None
    declared, granted = set(files.manifest.capabilities), set(record.grants)
    if declared - granted:
        return "rejected", (f"manifest requests capability {sorted(declared - granted)[0]!r}, "
                            f"which is not granted{reapprove}"), None
    if granted - declared:
        return "rejected", (f"trust record grants {sorted(granted - declared)[0]!r}, which the "
                            f"manifest does not declare (inconsistent; refused)"), None
    if WRITE_OUTPUT in granted and not os.path.isdir(record.output_dir or ""):
        return "rejected", "approved output_dir does not exist or is not a directory", None
    if state.error:
        return "quarantined", state.error, None
    st = state.get(name, files.fingerprint)
    if st.quarantined:
        return "quarantined", (f"after {st.consecutive_failures} consecutive failures (last: "
                               f"{st.last_failure}); run `xx plugins reset {name}` to allow it again"), None
    return "trusted", "verified; loads on first use", PluginEntry(name, ep, files, dist, record)


def option_from_spec(key: str, spec: Any) -> Option:
    """Rebuild an option declared by a plugin worker. Raises ValueError."""
    if not isinstance(key, str) or not KEY_RE.match(key):
        raise ValueError(f"invalid option name {str(key)[:40]!r}")
    if type(spec) is not dict or type(spec.get("doc")) is not str:
        raise ValueError(f"option {key!r}: invalid declaration")
    doc = clip(spec["doc"], 500)
    if spec.get("type") == "int" and set(spec) == {"type", "default", "minimum", "maximum", "doc"}:
        vals = (spec["default"], spec["minimum"], spec["maximum"])
        if any(type(v) is not int or abs(v) >= 10 ** 18 for v in vals):
            raise ValueError(f"option {key!r}: bounds must be integers below 10**18")
        return IntOption(spec["default"], spec["minimum"], spec["maximum"], doc)
    if spec.get("type") == "choice" and set(spec) == {"type", "default", "choices", "doc"}:
        choices = spec["choices"]
        if (type(choices) is not list or not 0 < len(choices) <= MAX_CHOICES
                or any(type(c) is not str or not 0 < len(c) <= 64 for c in choices)
                or type(spec["default"]) is not str):
            raise ValueError(f"option {key!r}: invalid choices")
        return ChoiceOption(spec["default"], choices, doc)
    raise ValueError(f"option {key!r}: unsupported option type")


class IsolatedAgent(Agent):
    """Stand-in for a third-party plugin; every run happens in a worker."""

    _registry: Any = None

    def run(self, task: str, ctx: Context) -> Result:
        return self._registry.execute(self.name, task, ctx)


@dataclass
class Registry:
    agents: Dict[str, type] = field(default_factory=dict)
    builtin: set = field(default_factory=set)
    plugins: List[PluginStatus] = field(default_factory=list)
    entries: Dict[str, PluginEntry] = field(default_factory=dict)
    notices: List[str] = field(default_factory=list)  # found while loading
    events: List[str] = field(default_factory=list)   # raised while running (e.g. quarantine)
    diagnostics: List[Tuple[str, str]] = field(default_factory=list)
    config_dir: str = ""
    import_path: List[str] = field(default_factory=list)
    entry_points: Optional[Callable[[str], List[Any]]] = None

    # ---------------------------------------------------------------- queries
    def problems(self) -> List[str]:
        """Warnings: configuration notices, and approved plugins that can't run."""
        out = list(self.notices)
        out += [f"trusted plugin {p.name!r} {p.status}: {p.detail}" for p in self.plugins
                if p.approved and p.status in ("rejected", "missing", "failed", "quarantined")]
        return out

    def status_of(self, name: str) -> Optional[PluginStatus]:
        matches = [p for p in self.plugins if p.name == name]
        return matches[0] if matches else None

    def _unknown(self, name: str) -> AgentError:
        known = ", ".join(sorted(self.agents)) or "none"
        msg = f"unknown agent {safe_text(name)!r} (available: {known})"
        st = self.status_of(safe_text(name))
        if st is not None and st.status not in ("ready",):
            msg += f"; plugin {st.name!r} is {st.status}: {st.detail}"
        return AgentError(msg)

    # ----------------------------------------------------------- registration
    def ensure(self, name: str) -> None:
        """Make `name` available, describing a trusted plugin in a worker if needed."""
        if name in self.agents:
            return
        entry = self.entries.get(name)
        st = self.status_of(name)
        if entry is None or st is None:
            raise self._unknown(name)
        if st.status == "failed":
            raise AgentFailure(name, "init", st.detail)
        try:
            reply = self._call(entry, "describe", {})
            cls = self._build_class(entry, reply.response)
        except AgentFailure as exc:
            st.status, st.detail = "failed", exc.message
            self._record(entry, exc.kind, exc.message)
            raise
        self.agents[name] = cls
        st.status, st.detail = "ready", "verified and loaded in an isolated worker"

    def ensure_all(self) -> List[AgentFailure]:
        failures = []
        for name in sorted(self.entries):
            try:
                self.ensure(name)
            except AgentFailure as exc:
                failures.append(exc)
        return failures

    def _build_class(self, entry: PluginEntry, response: Dict[str, Any]) -> type:
        def bad(msg: str) -> AgentFailure:
            return AgentFailure(entry.name, "protocol", f"invalid describe reply: {msg}")

        d = response.get("describe")
        if type(d) is not dict or set(d) != {"name", "description", "options"}:
            raise bad("wrong shape")
        if d["name"] != entry.name:
            raise bad("name does not match the entry point")
        if type(d["description"]) is not str or len(d["description"]) > MAX_DESCRIPTION_CHARS:
            raise bad(f"description must be a string of at most {MAX_DESCRIPTION_CHARS} characters")
        if type(d["options"]) is not dict or len(d["options"]) > MAX_OPTIONS:
            raise bad(f"options must be an object with at most {MAX_OPTIONS} entries")
        try:
            options = {k: option_from_spec(k, v) for k, v in d["options"].items()}
        except ValueError as exc:
            raise bad(str(exc)) from None
        cls = type(f"Plugin_{entry.name.replace('-', '_')}", (IsolatedAgent,),
                   {"name": entry.name, "description": d["description"], "options": options,
                    "_registry": self})
        validate_agent_class(cls)
        return cls

    def instantiate(self, name: str) -> Agent:
        if name not in self.agents:
            raise self._unknown(name)
        try:
            return self.agents[name]()
        except (Exception, SystemExit) as exc:
            raise AgentFailure(name, "init", describe_exception(exc), exc) from exc

    # -------------------------------------------------------------- execution
    def execute(self, name: str, task: str, ctx: Context) -> Result:
        """Execution-time trust check, then one sandboxed run."""
        registered = self.entries[name]
        entry = self._recheck(registered)
        rec = entry.record
        grants = set(rec.grants)
        temp_dir = tempfile.mkdtemp(prefix="xxagi-plugin-tmp-") if TEMP_STORAGE in grants else None
        root = os.path.realpath(ctx.root or ".") if READ_ROOT in grants else None
        out_dir = os.path.realpath(rec.output_dir) if WRITE_OUTPUT in grants else None
        declared = self.agents[name].options
        context = {"root": root, "temp_dir": temp_dir, "output_dir": out_dir,
                   "options": {k: v for k, v in ctx.options.items() if k in declared}}
        # Lone surrogates (undecodable argv bytes) can't cross the UTF-8 protocol.
        task = task.encode("utf-8", "surrogatepass").decode("utf-8", "replace")
        try:
            reply = self._call(entry, "run", {"context": context, "task": task}, temp_dir=temp_dir,
                               read=[p for p in (root,) if p],
                               write=[p for p in (temp_dir, out_dir) if p])
        except AgentFailure as exc:
            self._record(entry, exc.kind, exc.message)
            raise
        r = reply.response["result"]
        result = Result(output=r["output"], data=r["data"], ok=r["ok"], warnings=r["warnings"])
        try:
            result = validate_result(name, result)
        except AgentFailure as exc:
            self._record(entry, "contract", exc.message)
            raise
        self._record(entry, None, "")
        return result

    def _recheck(self, registered: PluginEntry) -> PluginEntry:
        name = registered.name
        trust = pc.load_trust(self.config_dir)
        state = pc.load_state(self.config_dir)
        rec = trust.records.get(name)
        if trust.error or rec is None or rec.decision != "trusted":
            raise AgentFailure(name, "blocked", trust.error or "no longer trusted in the trust file")
        status, detail, entry = verify(name, registered.ep, rec, state, self.import_path)
        if entry is None:
            raise AgentFailure(name, "blocked", f"{status}: {detail}")
        if (entry.files.fingerprint != registered.files.fingerprint
                or entry.record != registered.record):
            raise AgentFailure(name, "blocked", "plugin or its trust record changed during this "
                                                "invocation; run the command again")
        return entry

    def _call(self, entry: PluginEntry, op: str, extra: Dict[str, Any], temp_dir: Optional[str] = None,
              read: Iterable[str] = (), write: Iterable[str] = ()) -> isolation.WorkerReply:
        rec = entry.record
        import_read, import_list = import_read_paths(self.import_path)
        request = {
            "protocol": 1, "op": op,
            "plugin": {"name": entry.name, "module": entry.files.module, "attr": entry.files.attr},
            "limits": {"timeout_seconds": rec.timeout_seconds, "memory_mb": rec.memory_mb},
            # The worker adds the runtime paths its interpreter needs (stdlib,
            # lib-dynload, shared-library directories); see sandbox.runtime_read_paths.
            # Import-path entries outside site-packages and the standard
            # library are listing-only; see integrity.import_read_paths.
            "sandbox": {"read": sorted(set(import_read) | {entry.files.root} | set(read)),
                        "list": sorted(set(import_list)),
                        "write": list(write),
                        "network_ports": list(rec.network_ports) if NETWORK in rec.grants else None,
                        "required": rec.enforcement == "required"},
            "context": {"root": None, "temp_dir": None, "output_dir": None, "options": {}},
            "task": "",
        }
        request.update(extra)
        try:
            reply = isolation.exchange(request, timeout=rec.timeout_seconds,
                                       import_path=self.import_path, temp_dir=temp_dir,
                                       watch=list(write))
        except isolation.WorkerError as exc:
            if exc.diagnostics:
                self.diagnostics.append((entry.name, exc.diagnostics))
            raise AgentFailure(entry.name, exc.kind, exc.message,
                               diagnostics=exc.diagnostics) from None
        if reply.diagnostics:
            self.diagnostics.append((entry.name, reply.diagnostics))
        resp = reply.response
        if not resp["ok"]:
            kind, message = resp["error"]["kind"], resp["error"]["message"]
            if kind == "agent_error":
                raise AgentError(message)
            mapped = {"import": "init", "interface": "init", "request": "protocol"}.get(kind, kind)
            raise AgentFailure(entry.name, mapped, message, diagnostics=reply.diagnostics)
        expected = "describe" if op == "describe" else "result"
        if expected not in resp:
            raise AgentFailure(entry.name, "protocol", f"malformed worker response: expected "
                                                       f"{expected} for {op}", diagnostics=reply.diagnostics)
        return reply

    def _record(self, entry: PluginEntry, kind: Optional[str], message: str) -> None:
        """Update the consecutive-failure count; quarantine at the threshold."""
        if kind is not None and kind not in COUNTED_FAILURES:
            return  # environment problems (no sandbox, no worker) aren't the plugin's fault
        state = pc.load_state(self.config_dir)
        if state.error:
            return
        name, fp = entry.name, entry.files.fingerprint
        st = state.get(name, fp)
        if kind is None:
            if st.consecutive_failures == 0 and not st.quarantined:
                return
            st = pc.PluginState(fingerprint=fp, updated_at=pc.now_utc())
        else:
            st.consecutive_failures += 1
            st.last_failure = clip(f"{kind}: {message}", 200)
            st.updated_at = pc.now_utc()
            if st.consecutive_failures >= pc.FAILURE_THRESHOLD and not st.quarantined:
                st.quarantined = True
                self.events.append(f"plugin {name!r} quarantined after {st.consecutive_failures} "
                                    f"consecutive failures; run `xx plugins reset {name}` to allow it again")
                err = pc.audit(self.config_dir, "quarantine", name,
                               {"fingerprint": fp, "failures": st.consecutive_failures,
                                "last_failure": st.last_failure})
                if err:
                    self.events.append(err)
        state.plugins[name] = st
        try:
            pc.save_state(state)
        except (OSError, pc.ConfigFileError) as exc:
            self.events.append(f"plugin state not saved ({type(exc).__name__}); failures of "
                                f"{name!r} are not being counted")


def load_registry(
    trusted: Optional[Iterable[str]] = None,
    entry_points: Callable[[str], List[metadata.EntryPoint]] = None,
    config_directory: Optional[str] = None,
    import_path: Optional[List[str]] = None,
) -> Registry:
    """Build the registry. Runs no plugin code.

    `trusted` is accepted for Stage 0.2 API compatibility and ignored: trust
    comes only from the trust file.
    """
    from .agents import BUILTIN_AGENTS

    reg = Registry(config_dir=config_directory or pc.config_dir(),
                   import_path=search_path() if import_path is None else import_path,
                   entry_points=entry_points)
    for cls in BUILTIN_AGENTS:
        validate_agent_class(cls)
        reg.agents[cls.name] = cls
        reg.builtin.add(cls.name)

    if trusted_from_env():
        reg.notices.append(f"{TRUST_ENV} is no longer used and grants no trust (Stage 0.3); approve "
                           f"plugins with `xx plugins trust NAME` (see docs/PLUGINS.md)")
    trust = pc.load_trust(reg.config_dir)
    if trust.error:
        reg.notices.append(trust.error)
    state = pc.load_state(reg.config_dir)
    try:
        eps = (entry_points or _entry_points)(GROUP)
    except Exception as exc:  # broken package metadata must not break built-ins
        reg.plugins.append(PluginStatus("*", "", "", "failed",
                                        f"metadata error {describe_exception(exc)}"))
        if trust.records:
            reg.notices.append(f"plugins unavailable: metadata error {describe_exception(exc)}")
        return reg

    by_name: Dict[str, List[Any]] = {}
    for ep in eps:
        by_name.setdefault(ep.name, []).append(ep)

    for name in sorted(by_name):
        group = by_name[name]
        rec = trust.records.get(name)
        approved = rec is not None and rec.decision == "trusted"
        for ep in group:
            status = PluginStatus(safe_text(name), safe_text(str(ep.value)),
                                  safe_text(_dist_label(ep)), "", approved=approved)
            reg.plugins.append(status)
            if not NAME_RE.match(name):
                status.status, status.detail = "rejected", "invalid name"
            elif name in reg.builtin:
                status.status, status.detail = "rejected", "conflicts with built-in agent"
            elif len(group) > 1:
                status.status, status.detail = "rejected", (
                    f"ambiguous: {len(group)} installed entry points use this name")
            elif rec is None:
                status.status, status.detail = "untrusted", (
                    f"not loaded; review it, then approve with `xx plugins trust {name}`")
            elif rec.decision == "disabled":
                status.status, status.detail = "disabled", "disabled in the trust file"
            else:
                status.status, status.detail, entry = verify(name, ep, rec, state, reg.import_path)
                status.detail = safe_text(status.detail)
                if entry is not None:
                    reg.entries[name] = entry

    for name in sorted(set(trust.records) - set(by_name)):
        if trust.records[name].decision == "trusted":
            reg.plugins.append(PluginStatus(safe_text(name), "", "", "missing",
                                            "approved, but no installed entry point has this name",
                                            approved=True))
    return reg


def _dist_label(ep: Any) -> str:
    dist = getattr(ep, "dist", None)  # absent on Python 3.9
    return getattr(dist, "name", None) or "unknown"


def parse_target(value: str) -> Tuple[str, str]:
    return parse_entry_point(value)
