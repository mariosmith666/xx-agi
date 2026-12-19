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

import re
from dataclasses import dataclass, field
from typing import Any, ClassVar, Dict, List, Optional, Tuple

from . import strictjson
from .options import Option
from .strictjson import has_lone_surrogate, type_name

NAME_RE = re.compile(r"^[a-z][a-z0-9_-]{0,31}$")
MAX_OUTPUT_CHARS = 10_000_000


class AgentError(Exception):
    """Expected, user-facing failure (bad input, bad option, missing directory)."""


class ConfigError(AgentError):
    """Invalid CLI option or configuration value."""


class AgentFailure(Exception):
    """An agent crashed, failed to initialize, or broke the result contract."""

    def __init__(self, agent: str, kind: str, message: str, cause: Optional[BaseException] = None,
                 diagnostics: str = ""):
        super().__init__(f"agent {agent!r} {kind}: {message}")
        self.agent = agent
        # "init" | "exception" | "contract"; isolated plugins add "timeout",
        # "crash", "protocol", "sandbox", "unavailable" and "blocked".
        self.kind = kind
        self.message = message
        self.cause = cause
        self.diagnostics = diagnostics  # plugin worker stderr, shown only with --debug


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

    Isolated plugins (Stage 0.3) receive a reduced copy in their worker:
    `root` only with the `read_root` capability (else None), an empty
    `history`, only their own declared `options`, and `temp_dir` /
    `output_dir` only with `temp_storage` / `write_output`.
    """

    root: Optional[str] = "."
    history: List[Tuple[str, Result]] = field(default_factory=list)
    options: Dict[str, Any] = field(default_factory=dict)
    temp_dir: Optional[str] = None
    output_dir: Optional[str] = None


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
        raise ValueError(f"{type_name(cls)} object is not an Agent subclass")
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
    """Return `result` if it honours the contract, else raise AgentFailure.

    Uses exact type checks and `strictjson.check`, so no method or property
    defined by the agent runs during validation. Validation itself can only
    fail with AgentFailure.
    """

    def bad(msg: str) -> AgentFailure:
        return AgentFailure(agent, "contract", msg)

    if type(result) is not Result:  # subclasses could run code on attribute access
        raise bad(f"run() returned {type_name(result)}, expected Result")
    output, data, ok, warnings = result.output, result.data, result.ok, result.warnings
    if type(output) is not str:
        raise bad(f"Result.output is {type_name(output)}, expected str")
    if len(output) > MAX_OUTPUT_CHARS:
        raise bad(f"Result.output exceeds {MAX_OUTPUT_CHARS} characters")
    if has_lone_surrogate(output):
        raise bad("Result.output is not valid Unicode (lone surrogate)")
    if type(ok) is not bool:
        raise bad(f"Result.ok is {type_name(ok)}, expected bool")
    if type(data) is not dict:
        raise bad(f"Result.data is {type_name(data)}, expected dict")
    if type(warnings) is not list:
        raise bad("Result.warnings must be a list of str")
    if len(warnings) > strictjson.MAX_NODES:  # O(1): bound the loop below
        raise bad(f"Result.warnings has more than {strictjson.MAX_NODES} entries")
    if not all(type(w) is str for w in warnings):
        raise bad("Result.warnings must be a list of str")
    try:
        strictjson.check(warnings, root="Result.warnings")
        strictjson.check(data, root="Result.data")
    except strictjson.StrictJSONError as exc:
        raise bad(f"not strict JSON: {exc}") from None
    return result


# Backwards-compatible helpers (Stage 0.1 API).
def available():
    from .registry import load_registry

    return load_registry().agents


def get(name: str) -> Agent:
    from .registry import load_registry

    return load_registry().instantiate(name)
