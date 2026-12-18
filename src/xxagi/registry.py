"""Agent registry: built-in agents plus explicitly trusted plugins.

Trust policy (see docs/SECURITY_MODEL.md)
----------------------------------------
* A plugin is any entry point in the `xxagi.agents` group. Importing it runs
  arbitrary Python with this process's full permissions. There is NO sandbox.
* Plugins are discovered from installed-package metadata WITHOUT importing
  them. A plugin's code is imported only if its entry-point name is listed in
  the XXAGI_TRUSTED_PLUGINS environment variable (comma-separated).
* Never loaded, even if trusted: names that collide with a built-in agent,
  and names provided by more than one installed entry point (ambiguous).
* A trusted plugin that fails to import, fails validation, or whose class
  name differs from its entry-point name is reported and skipped; built-in
  agents keep working.
"""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from importlib import metadata
from typing import Callable, Dict, Iterable, List, Optional, Set

from .agent import NAME_RE, Agent, AgentError, AgentFailure, validate_agent_class
from .sanitize import safe_text
from .strictjson import describe_exception

GROUP = "xxagi.agents"
TRUST_ENV = "XXAGI_TRUSTED_PLUGINS"


def _entry_points(group: str) -> List[metadata.EntryPoint]:
    """`importlib.metadata.entry_points` for one group on Python 3.9 through 3.13.

    3.9 returns a dict of group -> list and rejects the `group=` keyword;
    3.10/3.11 return SelectableGroups; 3.12+ return EntryPoints with select().
    """
    eps = metadata.entry_points()
    if hasattr(eps, "select"):
        return list(eps.select(group=group))
    return list(eps.get(group, ()))  # Python 3.9


def trusted_from_env(environ: Optional[Dict[str, str]] = None) -> Set[str]:
    raw = (environ if environ is not None else os.environ).get(TRUST_ENV, "")
    return {part.strip() for part in raw.split(",") if part.strip()}


@dataclass
class PluginStatus:
    name: str
    target: str
    distribution: str
    status: str  # loaded | untrusted | rejected | failed | missing
    detail: str = ""


@dataclass
class Registry:
    agents: Dict[str, type] = field(default_factory=dict)
    builtin: Set[str] = field(default_factory=set)
    plugins: List[PluginStatus] = field(default_factory=list)

    def problems(self) -> List[str]:
        """Warnings about plugins the user trusted but that did not load."""
        return [f"trusted plugin {p.name!r} {p.status}: {p.detail}"
                for p in self.plugins if p.status in ("failed", "rejected", "missing")
                and p.detail.startswith("trusted")]

    def instantiate(self, name: str) -> Agent:
        if name not in self.agents:
            known = ", ".join(sorted(self.agents)) or "none"
            raise AgentError(f"unknown agent {safe_text(name)!r} (available: {known})")
        try:
            return self.agents[name]()
        except (Exception, SystemExit) as exc:
            raise AgentFailure(name, "init", describe_exception(exc), exc) from exc


def _dist_name(ep: metadata.EntryPoint) -> str:
    dist = getattr(ep, "dist", None)  # absent on Python 3.9
    return getattr(dist, "name", None) or "unknown"


def load_registry(
    trusted: Optional[Iterable[str]] = None,
    entry_points: Callable[[str], List[metadata.EntryPoint]] = None,
) -> Registry:
    from .agents import BUILTIN_AGENTS

    reg = Registry()
    for cls in BUILTIN_AGENTS:
        validate_agent_class(cls)
        reg.agents[cls.name] = cls
        reg.builtin.add(cls.name)

    trusted_set = set(trusted) if trusted is not None else trusted_from_env()
    try:
        eps = (entry_points or _entry_points)(GROUP)
    except Exception as exc:  # broken package metadata must not break built-ins
        reg.plugins.append(PluginStatus("*", "", "", "failed",
                                        f"trusted plugins unavailable: metadata error {describe_exception(exc)}"
                                        if trusted_set else f"metadata error {describe_exception(exc)}"))
        return reg

    by_name: Dict[str, List[metadata.EntryPoint]] = {}
    for ep in eps:
        by_name.setdefault(ep.name, []).append(ep)

    for name in sorted(by_name):
        group = by_name[name]
        is_trusted = name in trusted_set
        prefix = "trusted, " if is_trusted else ""
        for ep in group:
            status = PluginStatus(safe_text(name), safe_text(ep.value), safe_text(_dist_name(ep)), "")
            reg.plugins.append(status)
            if not NAME_RE.match(name):
                status.status, status.detail = "rejected", f"{prefix}invalid name"
            elif name in reg.builtin:
                status.status, status.detail = "rejected", f"{prefix}conflicts with built-in agent"
            elif len(group) > 1:
                status.status, status.detail = "rejected", (
                    f"{prefix}ambiguous: {len(group)} installed entry points use this name")
            elif not is_trusted:
                status.status, status.detail = "untrusted", f"not loaded; add to {TRUST_ENV} to enable"
            else:
                _load_one(reg, ep, status)

    for name in sorted(trusted_set - set(by_name)):
        reg.plugins.append(PluginStatus(safe_text(name), "", "", "missing",
                                        "trusted, but no installed entry point has this name"))
    return reg


def _load_one(reg: Registry, ep: metadata.EntryPoint, status: PluginStatus) -> None:
    try:
        obj = ep.load()
    except (Exception, SystemExit) as exc:
        status.status, status.detail = "failed", f"trusted, import error: {describe_exception(exc)}"
        return
    try:
        validate_agent_class(obj)
    except ValueError as exc:
        status.status, status.detail = "rejected", f"trusted, invalid interface: {exc}"
        return
    except Exception as exc:  # e.g. a metaclass raising on attribute access
        status.status, status.detail = "rejected", (
            f"trusted, invalid interface: {describe_exception(exc)}")
        return
    if obj.name != ep.name:
        status.status, status.detail = "rejected", (
            f"trusted, class name {obj.name!r} does not match entry-point name")
        return
    reg.agents[obj.name] = obj
    status.status, status.detail = "loaded", "trusted"
