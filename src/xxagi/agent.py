"""Agent contract and registry.

An agent is a class with a unique `name`, a one-line `description`, and a
`run(task, ctx)` method returning a `Result`. Built-in agents register with
`@register`; third-party packages expose agents through the `xxagi.agents`
entry-point group.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from importlib import metadata
from typing import Any, ClassVar


class AgentError(Exception):
    """Raised by an agent for an expected, user-facing failure."""


@dataclass
class Result:
    output: str
    data: dict[str, Any] = field(default_factory=dict)
    ok: bool = True


@dataclass
class Context:
    """State shared across one CLI invocation or pipeline."""

    root: str = "."
    history: list[tuple[str, Result]] = field(default_factory=list)
    options: dict[str, Any] = field(default_factory=dict)


class Agent:
    name: ClassVar[str] = ""
    description: ClassVar[str] = ""

    def run(self, task: str, ctx: Context) -> Result:  # pragma: no cover
        raise NotImplementedError


_REGISTRY: dict[str, type[Agent]] = {}
_plugins_loaded = False


def register(cls: type[Agent]) -> type[Agent]:
    if not cls.name:
        raise ValueError(f"{cls.__qualname__} has no name")
    if cls.name in _REGISTRY and _REGISTRY[cls.name] is not cls:
        raise ValueError(f"agent name already registered: {cls.name}")
    _REGISTRY[cls.name] = cls
    return cls


def _load_plugins() -> None:
    global _plugins_loaded
    if _plugins_loaded:
        return
    _plugins_loaded = True
    from . import agents  # noqa: F401  (registers built-ins)

    for ep in metadata.entry_points(group="xxagi.agents"):
        try:
            obj = ep.load()
        except Exception as exc:  # a broken plugin must not kill the CLI
            import sys

            print(f"xx: skipping plugin {ep.name!r}: {exc}", file=sys.stderr)
            continue
        if isinstance(obj, type) and issubclass(obj, Agent) and obj.name not in _REGISTRY:
            register(obj)


def available() -> dict[str, type[Agent]]:
    _load_plugins()
    return dict(sorted(_REGISTRY.items()))


def get(name: str) -> Agent:
    agents = available()
    if name not in agents:
        known = ", ".join(agents) or "none"
        raise AgentError(f"unknown agent {name!r} (available: {known})")
    return agents[name]()
