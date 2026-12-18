"""Agent contract: the types every agent (built-in or plugin) works with.

Contract
--------
* An agent is a subclass of `Agent` with a valid `name` (see NAME_RE), a
  `description` string, an `options` mapping of declared options, and a
  `run(task: str, ctx: Context) -> Result` method.
* `run` must return a `Result`. Anything else is a contract violation and is
  reported as an agent failure (exit code 3), never passed downstream.
* Expected, user-facing failures (bad input) raise `AgentError` (exit code 2).
* `Result.ok=False` means "ran correctly, produced nothing" (exit code 1) and
  stops a pipeline.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any, ClassVar, Dict, List, Optional, Tuple

from .options import Option

NAME_RE = re.compile(r"^[a-z][a-z0-9_-]{0,31}$")
MAX_OUTPUT_CHARS = 10_000_000


class AgentError(Exception):
    """Expected, user-facing failure (bad input, bad option, missing directory)."""


class ConfigError(AgentError):
    """Invalid CLI option or configuration value."""


class AgentFailure(Exception):
    """An agent crashed, failed to initialize, or broke the result contract."""

    def __init__(self, agent: str, kind: str, message: str, cause: Optional[BaseException] = None):
        super().__init__(f"agent {agent!r} {kind}: {message}")
        self.agent = agent
        self.kind = kind  # "init" | "exception" | "contract"
        self.message = message
        self.cause = cause


@dataclass
class Result:
    output: str
    data: Dict[str, Any] = field(default_factory=dict)
    ok: bool = True
    warnings: List[str] = field(default_factory=list)


@dataclass
class Context:
    """State shared across one CLI invocation or pipeline.

    `options` holds the raw `-o KEY=VALUE` strings overlaid with the current
    agent's declared options, already parsed and validated.
    """

    root: str = "."
    history: List[Tuple[str, Result]] = field(default_factory=list)
    options: Dict[str, Any] = field(default_factory=dict)


class Agent:
    name: ClassVar[str] = ""
    description: ClassVar[str] = ""
    options: ClassVar[Dict[str, Option]] = {}

    def run(self, task: str, ctx: Context) -> Result:  # pragma: no cover
        raise NotImplementedError

    def option(self, ctx: Context, key: str) -> Any:
        """Validated value of declared option `key` (default if not given)."""
        opt = self.options[key]
        return opt.coerce(key, ctx.options.get(key, opt.default))


def validate_agent_class(cls: Any) -> None:
    """Raise ValueError if `cls` does not satisfy the agent interface."""
    if not isinstance(cls, type) or not issubclass(cls, Agent):
        raise ValueError(f"{cls!r} is not an Agent subclass")
    if not isinstance(cls.name, str) or not NAME_RE.match(cls.name):
        raise ValueError(f"{cls.__qualname__}: invalid agent name {cls.name!r} "
                         f"(must match {NAME_RE.pattern})")
    if not isinstance(cls.description, str):
        raise ValueError(f"{cls.__qualname__}: description must be a string")
    if cls.run is Agent.run or not callable(cls.run):
        raise ValueError(f"{cls.__qualname__}: does not implement run()")
    if not isinstance(cls.options, dict):
        raise ValueError(f"{cls.__qualname__}: options must be a dict")
    for key, opt in cls.options.items():
        if not isinstance(key, str) or not re.match(r"^[a-z][a-z0-9_]{0,31}$", key):
            raise ValueError(f"{cls.__qualname__}: invalid option name {key!r}")
        if not isinstance(opt, Option):
            raise ValueError(f"{cls.__qualname__}: option {key!r} is not an Option")


def register(cls):
    """Validate an agent class at definition time. Kept for compatibility.

    Registration itself happens in `xxagi.registry`: built-ins are listed in
    `xxagi.agents.BUILTIN_AGENTS`, plugins come from trusted entry points.
    """
    validate_agent_class(cls)
    return cls


def validate_result(agent: str, result: Any) -> Result:
    """Return `result` if it honours the contract, else raise AgentFailure."""

    def bad(msg: str) -> AgentFailure:
        return AgentFailure(agent, "contract", msg)

    if not isinstance(result, Result):
        raise bad(f"run() returned {type(result).__name__}, expected Result")
    if not isinstance(result.output, str):
        raise bad(f"Result.output is {type(result.output).__name__}, expected str")
    if len(result.output) > MAX_OUTPUT_CHARS:
        raise bad(f"Result.output exceeds {MAX_OUTPUT_CHARS} characters")
    if not isinstance(result.ok, bool):
        raise bad(f"Result.ok is {type(result.ok).__name__}, expected bool")
    if not isinstance(result.data, dict):
        raise bad(f"Result.data is {type(result.data).__name__}, expected dict")
    if not isinstance(result.warnings, list) or not all(isinstance(w, str) for w in result.warnings):
        raise bad("Result.warnings must be a list of str")
    try:
        json.dumps(result.data, allow_nan=False, default=str)
    except (TypeError, ValueError, RecursionError) as exc:
        raise bad(f"Result.data is not JSON-serializable: {exc}") from None
    return result


# Backwards-compatible helpers (Stage 0.1 API).
def available():
    from .registry import load_registry

    return load_registry().agents


def get(name: str) -> Agent:
    from .registry import load_registry

    return load_registry().instantiate(name)
