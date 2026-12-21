"""Deterministic acceptance checks for task results (Stage 0.4).

These are checks of the result against criteria written in the plan, not a
judgement of whether the result is correct or true. A passing check means
only that the stated criterion holds.

Criteria (all optional):
    ok              bool   Result.ok must equal this
    output_contains [str]  each string must occur in Result.output (case-sensitive)
    output_nonempty bool   Result.output must contain non-whitespace
    data_has        [str]  each key must exist in Result.data
    data_min_items  {key: n}  Result.data[key] must be a list or object with >= n items
    data_equals     {key: value}  Result.data[key] must equal value (JSON equality)
    no_warnings     bool   Result.warnings must be empty
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict, List

from ..agent import Result

_KINDS = {"ok": bool, "output_contains": list, "output_nonempty": bool, "data_has": list,
          "data_min_items": dict, "data_equals": dict, "no_warnings": bool}


@dataclass(frozen=True)
class Check:
    criterion: str
    passed: bool
    detail: str

    def to_json(self) -> Dict[str, Any]:
        return {"criterion": self.criterion, "passed": self.passed, "detail": self.detail}


def validate_criteria(accept: Dict[str, Any]) -> None:
    for key, value in accept.items():
        kind = _KINDS.get(key)
        if kind is None:
            raise ValueError(f"unknown criterion {key!r}")
        if type(value) is not kind:
            raise ValueError(f"{key} must be {kind.__name__}")
        if kind is list and not all(type(v) is str for v in value):
            raise ValueError(f"{key} must be a list of strings")
        if key == "data_min_items" and not all(type(n) is int and n >= 0 for n in value.values()):
            raise ValueError("data_min_items values must be integers >= 0")


def check_result(result: Result, accept: Dict[str, Any]) -> List[Check]:
    checks: List[Check] = []

    def add(criterion: str, passed: bool, detail: str) -> None:
        checks.append(Check(criterion, passed, detail))

    if "ok" in accept:
        add("ok", result.ok == accept["ok"], f"Result.ok is {result.ok}")
    if accept.get("output_nonempty"):
        add("output_nonempty", bool(result.output.strip()), f"{len(result.output)} characters")
    for text in accept.get("output_contains", []):
        add(f"output_contains {text!r}", text in result.output,
            "found" if text in result.output else "not found")
    for key in accept.get("data_has", []):
        add(f"data_has {key!r}", key in result.data, "present" if key in result.data else "absent")
    for key, n in accept.get("data_min_items", {}).items():
        value = result.data.get(key)
        size = len(value) if isinstance(value, (list, dict)) else None
        add(f"data_min_items {key!r} >= {n}", size is not None and size >= n,
            "absent or not a list/object" if size is None else f"{size} items")
    for key, expected in accept.get("data_equals", {}).items():
        actual = result.data.get(key, _MISSING)
        add(f"data_equals {key!r}", actual is not _MISSING and actual == expected
            and type(actual) is type(expected), "equal" if actual == expected else "differs")
    if accept.get("no_warnings"):
        add("no_warnings", not result.warnings, f"{len(result.warnings)} warnings")
    return checks


_MISSING = object()
