"""Declared agent options and strict `-o KEY=VALUE` validation."""
from __future__ import annotations

import re
from typing import Any, Dict, Iterable, List, Sequence, Tuple

KEY_RE = re.compile(r"^[a-z][a-z0-9_]{0,31}$")
INT_RE = re.compile(r"^[+-]?[0-9]{1,18}$")


def _config_error(msg: str) -> Exception:
    from .agent import ConfigError  # local import: agent.py imports this module

    return ConfigError(msg)


class Option:
    def __init__(self, default: Any, doc: str = ""):
        self.default = default
        self.doc = doc

    def parse(self, key: str, raw: str) -> Any:  # pragma: no cover
        raise NotImplementedError

    def describe(self) -> str:  # pragma: no cover
        raise NotImplementedError

    def coerce(self, key: str, value: Any) -> Any:
        """Validate a value that may come from the CLI (str) or a direct API call."""
        if not isinstance(value, str):
            raise _config_error(f"option {key}: expected a string, got {type(value).__name__}")
        return self.parse(key, value)


class IntOption(Option):
    def __init__(self, default: int, minimum: int, maximum: int, doc: str = ""):
        if not minimum <= default <= maximum:
            raise ValueError("default outside [minimum, maximum]")
        super().__init__(default, doc)
        self.minimum = minimum
        self.maximum = maximum

    def parse(self, key: str, raw: str) -> int:
        if not INT_RE.match(raw):
            raise _config_error(f"option {key}: expected an integer, got {raw!r}")
        value = int(raw)
        if not self.minimum <= value <= self.maximum:
            raise _config_error(
                f"option {key}: must be between {self.minimum} and {self.maximum}, got {value}")
        return value

    def coerce(self, key: str, value: Any) -> int:
        if isinstance(value, bool) or not isinstance(value, (int, str)):
            raise _config_error(f"option {key}: expected an integer, got {type(value).__name__}")
        return self.parse(key, str(value))

    def describe(self) -> str:
        return f"integer {self.minimum}..{self.maximum}, default {self.default}"


class ChoiceOption(Option):
    def __init__(self, default: str, choices: Sequence[str], doc: str = ""):
        if default not in choices:
            raise ValueError("default not in choices")
        super().__init__(default, doc)
        self.choices = tuple(choices)

    def parse(self, key: str, raw: str) -> str:
        if raw not in self.choices:
            raise _config_error(
                f"option {key}: must be one of {', '.join(self.choices)}, got {raw!r}")
        return raw

    def describe(self) -> str:
        return f"one of {'|'.join(self.choices)}, default {self.default}"


def parse_pairs(pairs: Iterable[str]) -> Dict[str, str]:
    """Parse repeated `KEY=VALUE` strings. Rejects malformed and duplicate keys."""
    out: Dict[str, str] = {}
    for pair in pairs:
        key, sep, value = pair.partition("=")
        if not sep:
            raise _config_error(f"bad option {pair!r}, expected KEY=VALUE")
        if not KEY_RE.match(key):
            raise _config_error(f"bad option name {key!r}, expected lowercase letters, digits, _")
        if key in out:
            raise _config_error(f"option {key} given more than once")
        out[key] = value
    return out


def resolve(raw: Dict[str, str], agents: List[Tuple[str, type]]) -> Dict[str, Dict[str, Any]]:
    """Validate raw options against the agents in a run or pipeline.

    Every key must be declared by at least one agent in the chain. Returns the
    parsed options (defaults filled in) per agent name.
    """
    declared = {k for _, cls in agents for k in cls.options}
    unknown = sorted(set(raw) - declared)
    if unknown:
        names = ", ".join(n for n, _ in agents)
        known = ", ".join(sorted(declared)) or "none"
        raise _config_error(
            f"unknown option {unknown[0]!r} for {names} (accepted: {known})")
    resolved: Dict[str, Dict[str, Any]] = {}
    for name, cls in agents:
        resolved[name] = {
            key: opt.parse(key, raw[key]) if key in raw else opt.default
            for key, opt in cls.options.items()
        }
    return resolved
