"""Strict, resource-bounded JSON validation and serialization.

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
  Shared (non-cyclic) references are allowed and are counted once per
  occurrence, exactly as they would be serialized.

Size limit (Stage 0.2.2): one budget, `MAX_JSON_BYTES` UTF-8 bytes, enforced
at three points:

1. any single string or dict key: its UTF-8 length must be <= the limit;
2. the whole value: its *compact* serialized size (UTF-8, no indentation,
   no escaping; a lower bound on the real output) must be <= the limit;
   strings and keys are counted in aggregate across all nesting levels;
3. `dumps()`: the actual serialized document, counted while it's produced,
   must be <= the limit, otherwise nothing is returned.

The walk is iterative. It visits one value at a time from a stack of
iterators, so it never builds a list of a container's children, and it
stops as soon as a limit is crossed. It never calls methods on the values it
checks, and it can't raise anything except StrictJSONError.
"""
from __future__ import annotations

import json
import math
from typing import Any, List, Optional

MAX_DEPTH = 64
MAX_NODES = 1_000_000
MAX_INT_BITS = 4096  # ~1233 decimal digits; Python's str-conversion limit is 4300
MAX_JSON_BYTES = 16 * 1024 * 1024  # 16 MiB; see docs/SECURITY_MODEL.md §5

MAX_MESSAGE_CHARS = 2000  # cap on agent-supplied exception text in error output
_LOG10_2 = math.log10(2)
_JSON_WS = " \t\n\r"
_MAX_INDENT = 8
_MAX_SEPARATOR_CHARS = 5
_REFUSED_KWARGS = ("default", "cls", "allow_nan", "ensure_ascii", "check_circular")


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
    return f"{type_name(exc)}: {clip(message)}" if message else type_name(exc)


def clip(text: str, limit: int = MAX_MESSAGE_CHARS) -> str:
    """Bound a message's length so error output can never be oversized."""
    if len(text) <= limit:
        return text
    return f"{text[:limit]}... [truncated, {len(text)} characters total]"


def has_lone_surrogate(s: str) -> bool:
    if s.isascii():
        return False
    try:
        s.encode("utf-8")
    except UnicodeEncodeError:
        return True
    return False


def utf8_len(s: str, limit: int) -> int:
    """UTF-8 byte length of exact str `s`; -1 if it has a lone surrogate.

    Returns `limit + 1` without encoding when `s` has more characters than
    `limit` (a char is at least one byte), so an oversized string is never
    copied.
    """
    if len(s) > limit:
        return limit + 1
    if s.isascii():
        return len(s)
    try:
        return len(s.encode("utf-8"))
    except UnicodeEncodeError:
        return -1


def _int_decimal_digits(v: int) -> int:
    """Return the exact decimal digit count without converting the int to str.

    Values are already bounded by MAX_INT_BITS before this helper is called,
    so the largest power constructed is small (about 1,234 decimal digits).
    The logarithm supplies a close estimate; integer comparisons correct any
    floating-point rounding at powers-of-ten boundaries.
    """
    n = -v if v < 0 else v
    if n == 0:
        return 1 + (1 if v < 0 else 0)
    digits = int((n.bit_length() - 1) * _LOG10_2) + 1
    while n >= 10 ** digits:
        digits += 1
    while n < 10 ** (digits - 1):
        digits -= 1
    return digits + (1 if v < 0 else 0)


def _validated_limit(max_bytes: Optional[int]) -> int:
    """Validate a caller-supplied byte budget without accepting bools."""
    if max_bytes is None:
        return MAX_JSON_BYTES
    if type(max_bytes) is not int:
        raise TypeError("max_bytes must be an exact int")
    if max_bytes <= 0:
        raise ValueError("max_bytes must be positive")
    if max_bytes > MAX_JSON_BYTES:
        raise ValueError(f"max_bytes cannot exceed MAX_JSON_BYTES ({MAX_JSON_BYTES})")
    return max_bytes


def _validate_encoder_options(kw: dict) -> None:
    """Restrict formatting options to bounded RFC 8259 whitespace forms."""
    indent = kw.get("indent", None)
    if indent is not None:
        if type(indent) is int:
            if not 0 <= indent <= _MAX_INDENT:
                raise ValueError(f"indent integer must be between 0 and {_MAX_INDENT}")
        elif type(indent) is str:
            if len(indent) > _MAX_INDENT or any(ch not in _JSON_WS for ch in indent):
                raise ValueError("indent string must contain at most 8 JSON whitespace characters")
        else:
            raise TypeError("indent must be None, an exact int, or an exact str")

    separators = kw.get("separators", None)
    if separators is not None:
        if type(separators) is not tuple or len(separators) != 2:
            raise TypeError("separators must be an exact 2-tuple of strings")
        item, key = separators
        if type(item) is not str or type(key) is not str:
            raise TypeError("separators must be an exact 2-tuple of strings")
        if (not item.startswith(",") or len(item) > _MAX_SEPARATOR_CHARS
                or any(ch not in _JSON_WS for ch in item[1:])):
            raise ValueError("item separator must be a comma followed by JSON whitespace")
        if (not key.startswith(":") or len(key) > _MAX_SEPARATOR_CHARS
                or any(ch not in _JSON_WS for ch in key[1:])):
            raise ValueError("key separator must be a colon followed by JSON whitespace")

    if "sort_keys" in kw and type(kw["sort_keys"]) is not bool:
        raise TypeError("sort_keys must be an exact bool")
    if "skipkeys" in kw:
        if type(kw["skipkeys"]) is not bool:
            raise TypeError("skipkeys must be an exact bool")
        if kw["skipkeys"]:
            raise ValueError("skipkeys=True is not permitted by strict JSON")


def check(value: Any, root: str = "$", max_bytes: Optional[int] = None) -> int:
    """Raise StrictJSONError if `value` is not strict JSON within the limits.

    Returns the compact serialized size in UTF-8 bytes (a lower bound on the
    size of any serialization of `value`).
    """
    limit = _validated_limit(max_bytes)
    max_nodes, max_depth, max_bits = MAX_NODES, MAX_DEPTH, MAX_INT_BITS
    # One frame per open container: [iterator, is_dict, key/index of the
    # child being visited (None before the first child or while a key is
    # being checked), id(container), number of children seen].
    frames: List[list] = []
    open_ids = set()  # ids of containers on the current path (cycle check)
    nodes = 0
    size = 0

    def where() -> str:
        parts = [root]
        for _, is_dict, key, _, _ in frames:
            if key is not None:
                parts.append(f"[{_key_repr(key)}]" if is_dict else f"[{key}]")
        return "".join(parts)

    v = value
    try:
        while True:
            # ---- visit v ----
            nodes += 1
            if nodes > max_nodes:
                raise StrictJSONError(root, f"more than {max_nodes} values")
            t = type(v)
            if t is str:
                n = utf8_len(v, limit)
                if n < 0:
                    raise StrictJSONError(where(), "string is not valid Unicode (lone surrogate)")
                if n > limit:
                    raise StrictJSONError(where(), f"string exceeds the {limit}-byte UTF-8 limit")
                size += n + 2
            elif t is float:
                if not math.isfinite(v):
                    raise StrictJSONError(where(), f"non-finite float {v!r} is not valid JSON")
                size += len(float.__repr__(v))
            elif t is int:
                if v.bit_length() > max_bits:
                    raise StrictJSONError(where(), f"integer larger than {max_bits} bits")
                size += _int_decimal_digits(v)
            elif t is bool:
                size += 4 if v else 5
            elif t is type(None):
                size += 4
            elif t is dict or t is list or t is tuple:
                if id(v) in open_ids:
                    raise StrictJSONError(where(), "circular reference")
                if len(frames) >= max_depth:
                    raise StrictJSONError(where(), f"nesting deeper than {max_depth} levels")
                open_ids.add(id(v))
                frames.append([iter(v.items()) if t is dict else iter(v), t is dict, None, id(v), 0])
                size += 2
            else:
                raise StrictJSONError(where(), f"unsupported type {type_name(v)}")
            if size > limit:
                raise StrictJSONError(root, f"JSON size exceeds the {limit}-byte limit "
                                            f"(reached at {where()})")

            # ---- advance to the next value ----
            while frames:
                frame = frames[-1]
                try:
                    item = next(frame[0])
                except StopIteration:
                    frames.pop()
                    open_ids.discard(frame[3])
                    continue
                if frame[4]:
                    size += 1  # separator
                frame[4] += 1
                if frame[1]:
                    key, v = item
                    frame[2] = None  # errors about the key point at the container
                    if type(key) is not str:
                        raise StrictJSONError(
                            where(), f"dict key of type {type_name(key)} (JSON keys must be str)")
                    n = utf8_len(key, limit)
                    if n < 0:
                        raise StrictJSONError(where(), "dict key is not valid Unicode (lone surrogate)")
                    if n > limit:
                        raise StrictJSONError(where(), f"dict key exceeds the {limit}-byte UTF-8 limit")
                    frame[2] = key
                    size += n + 3  # quotes and colon
                else:
                    frame[2] = frame[4] - 1
                    v = item
                break
            else:
                return size
    except RuntimeError as exc:  # e.g. "dictionary changed size during iteration"
        raise StrictJSONError(where(), f"container changed during validation ({exc})") from None


class _StrictEncoder(json.JSONEncoder):
    def default(self, o: Any) -> Any:
        # Reached only if a value changed after check(). Never converts.
        raise StrictJSONError("$", f"unsupported type {type_name(o)}")


def dumps(value: Any, *, max_bytes: Optional[int] = None, **kw: Any) -> str:
    """Strictly validate, then serialize within the byte limit.

    The output is ASCII (`ensure_ascii=True`), so its length in characters is
    its size in UTF-8 bytes. It's produced incrementally and abandoned as
    soon as it would exceed the limit, so a partial document is never
    returned. Formatting is deliberately bounded: indentation is at most
    eight JSON-whitespace characters per level, separators are a comma or
    colon followed by at most four JSON-whitespace characters, and
    `sort_keys` must be an exact bool. `max_bytes` must be a positive exact
    int no larger than MAX_JSON_BYTES. Options that could convert values or
    relax the checks are refused.
    """
    for name in _REFUSED_KWARGS:
        if name in kw:
            raise TypeError(f"strictjson.dumps does not accept {name}=")
    limit = _validated_limit(max_bytes)
    _validate_encoder_options(kw)
    check(value, max_bytes=limit)
    encoder = _StrictEncoder(allow_nan=False, ensure_ascii=True, **kw)
    chunks: List[str] = []
    total = 0
    try:
        for chunk in encoder.iterencode(value):
            total += len(chunk)
            if total > limit:
                raise StrictJSONError("$", f"serialized JSON exceeds the {limit}-byte limit")
            chunks.append(chunk)
    except StrictJSONError:
        raise
    except Exception as exc:  # value mutated after check(): never let it escape raw
        raise StrictJSONError("$", f"serialization failed: {describe_exception(exc)}") from None
    return "".join(chunks)
