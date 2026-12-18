"""Strict JSON validation and serialization.

`check(value)` accepts only values that serialize to standard JSON (RFC 8259)
with no conversion of any kind:

* None, bool, int, float, str, list, tuple, dict, using EXACT built-in types
  only. Subclasses are rejected because their methods (`__str__`,
  `__repr__`, `__iter__`, properties) could run arbitrary agent code during
  serialization.
* dict keys must be str. JSON's silent `1 -> "1"` key coercion is refused.
* floats must be finite (no NaN or Infinity).
* ints must fit `MAX_INT_BITS`, so Python's int-to-str digit limit is never hit.
* strings must be valid Unicode (no lone surrogates).
* nesting depth <= MAX_DEPTH, total values <= MAX_NODES, no reference cycles.

The walk is iterative and never calls methods on the values it checks, so it
can't raise anything except StrictJSONError.
"""
from __future__ import annotations

import json
import math
from typing import Any, List, Tuple

MAX_DEPTH = 64
MAX_NODES = 1_000_000
MAX_INT_BITS = 4096  # ~1233 decimal digits; Python's str-conversion limit is 4300


class StrictJSONError(ValueError):
    """Value is not strict JSON. `path` is a JSONPath-like location."""

    def __init__(self, path: str, reason: str):
        super().__init__(f"{path}: {reason}")
        self.path = path
        self.reason = reason


_TYPE_NAME = type.__dict__["__name__"]


def type_name(obj: Any) -> str:
    """Class name of `obj` without running a metaclass `__getattribute__`."""
    try:
        return _TYPE_NAME.__get__(type(obj), type)
    except Exception:  # pragma: no cover - defensive
        return "object"


def _key_repr(key: str) -> str:
    return repr(key if len(key) <= 40 else key[:40] + "...")


def describe_exception(exc: BaseException) -> str:
    """`TypeName: message` for an exception raised by agent code.

    `str(exc)` runs the exception's own `__str__`, which may itself raise;
    that must never turn error reporting into a crash.
    """
    try:
        message = str(exc)
        if type(message) is not str:  # pragma: no cover - str() guarantees str
            raise TypeError
    except Exception:
        message = "<exception message unavailable: __str__ failed>"
    return f"{type_name(exc)}: {message}" if message else type_name(exc)


def has_lone_surrogate(s: str) -> bool:
    try:
        s.encode("utf-8")
    except UnicodeEncodeError:
        return True
    return False


def check(value: Any, root: str = "$") -> None:
    """Raise StrictJSONError if `value` is not strict JSON."""
    nodes = 0
    # stack entries: (value, path, depth, ancestors-ids)
    stack: List[Tuple[Any, str, int, frozenset]] = [(value, root, 0, frozenset())]
    while stack:
        v, path, depth, ancestors = stack.pop()
        nodes += 1
        if nodes > MAX_NODES:
            raise StrictJSONError(root, f"more than {MAX_NODES} values")
        t = type(v)
        if t is str:
            if has_lone_surrogate(v):
                raise StrictJSONError(path, "string is not valid Unicode (lone surrogate)")
        elif t is float:
            if not math.isfinite(v):
                raise StrictJSONError(path, f"non-finite float {v!r} is not valid JSON")
        elif t is int:
            if v.bit_length() > MAX_INT_BITS:
                raise StrictJSONError(path, f"integer larger than {MAX_INT_BITS} bits")
        elif t is bool or t is type(None):
            pass
        elif t is dict or t is list or t is tuple:
            if id(v) in ancestors:
                raise StrictJSONError(path, "circular reference")
            if depth >= MAX_DEPTH:
                raise StrictJSONError(path, f"nesting deeper than {MAX_DEPTH} levels")
            inner = ancestors | {id(v)}
            if t is dict:
                children = []
                for k, child in v.items():
                    if type(k) is not str:
                        raise StrictJSONError(
                            path, f"dict key of type {type_name(k)} (JSON keys must be str)")
                    if has_lone_surrogate(k):
                        raise StrictJSONError(path, "dict key is not valid Unicode (lone surrogate)")
                    children.append((child, f"{path}[{_key_repr(k)}]", depth + 1, inner))
            else:
                children = [(child, f"{path}[{i}]", depth + 1, inner) for i, child in enumerate(v)]
            stack.extend(reversed(children))
        else:
            raise StrictJSONError(path, f"unsupported type {type_name(v)}")


def dumps(value: Any, **kw: Any) -> str:
    """Strictly validate, then serialize. No `default=`/`cls=` hook, no NaN."""
    for hook in ("default", "cls", "allow_nan"):
        if hook in kw:
            raise TypeError(f"strictjson.dumps does not accept {hook}=")
    check(value)
    return json.dumps(value, allow_nan=False, **kw)
