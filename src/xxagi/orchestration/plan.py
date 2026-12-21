"""Execution plans: a validated dependency graph of agent tasks (Stage 0.4).

A plan is strict JSON (UTF-8, no duplicate keys, no NaN):

    {"version": 1,
     "request": "optional original request text, kept verbatim",
     "tasks": [
       {"id": "find", "agent": "researcher", "input": "latency",
        "options": {"limit": 20}, "timeout": 30, "retries": 0,
        "accept": {"ok": true, "data_min_items": {"hits": 1}}},
       {"id": "stats", "agent": "analyst", "input_from": ["find"]}
     ]}

* `input` is literal task text; `input_from` lists task ids whose outputs,
  joined by newlines, become the input. Exactly one of them is required.
  Every `input_from` id is also a dependency.
* `depends_on` adds ordering without passing output.
* `timeout` (seconds, 0.1-3600, default 60) bounds one attempt;
  `retries` (0-3, default 0) bounds further attempts after a retryable
  failure (timeout, agent fault). Nothing is retried indefinitely.
* `accept` holds deterministic acceptance criteria (see verify.py).

Validation rejects unknown keys, duplicate or malformed ids, unknown
dependencies, self-dependencies and cycles, before anything runs.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

from .. import strictjson
from ..agent import NAME_RE

PLAN_VERSION = 1
MAX_TASKS = 64
MAX_PLAN_BYTES = 1 << 20
MAX_INPUT_CHARS = 1_000_000
MAX_RETRIES = 3
MIN_TIMEOUT, MAX_TIMEOUT, DEFAULT_TIMEOUT = 0.1, 3600.0, 60.0
TASK_ID_RE = re.compile(r"^[a-z][a-z0-9_-]{0,31}$")
_TASK_KEYS = {"id", "agent", "input", "input_from", "depends_on", "options", "timeout", "retries",
              "accept"}


class PlanError(ValueError):
    """The plan is invalid; nothing was run."""


@dataclass(frozen=True)
class TaskSpec:
    id: str
    agent: str
    input: Optional[str]
    input_from: Tuple[str, ...]
    depends_on: Tuple[str, ...]
    options: Dict[str, Any] = field(default_factory=dict)
    timeout: float = DEFAULT_TIMEOUT
    retries: int = 0
    accept: Dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class Plan:
    request: str
    tasks: Tuple[TaskSpec, ...]
    order: Tuple[str, ...]   # a topological order, stable with respect to the file

    def task(self, task_id: str) -> TaskSpec:
        for t in self.tasks:
            if t.id == task_id:
                return t
        raise KeyError(task_id)

    def to_json(self) -> Dict[str, Any]:
        return {"version": PLAN_VERSION, "request": self.request,
                "tasks": [{"id": t.id, "agent": t.agent, "input": t.input,
                           "input_from": list(t.input_from), "depends_on": list(t.depends_on),
                           "options": dict(t.options), "timeout": t.timeout,
                           "retries": t.retries, "accept": dict(t.accept)} for t in self.tasks]}


def _ids(value: Any, where: str) -> Tuple[str, ...]:
    if isinstance(value, str):
        value = [value]
    if type(value) is not list or not all(type(v) is str for v in value):
        raise PlanError(f"{where} must be a task id or a list of task ids")
    if len(set(value)) != len(value):
        raise PlanError(f"{where} repeats a task id")
    return tuple(value)


def _task(raw: Any, index: int) -> TaskSpec:
    where = f"tasks[{index}]"
    if type(raw) is not dict:
        raise PlanError(f"{where} must be an object")
    unknown = sorted(set(raw) - _TASK_KEYS)
    if unknown:
        raise PlanError(f"{where}: unknown key {unknown[0]!r}")
    tid, agent = raw.get("id"), raw.get("agent")
    if type(tid) is not str or not TASK_ID_RE.match(tid):
        raise PlanError(f"{where}: id must match {TASK_ID_RE.pattern}")
    where = f"task {tid!r}"
    if type(agent) is not str or not NAME_RE.match(agent):
        raise PlanError(f"{where}: agent must be an agent name")
    has_input, has_from = "input" in raw, "input_from" in raw
    if has_input == has_from:
        raise PlanError(f"{where}: give exactly one of input and input_from")
    text = raw.get("input")
    if has_input and (type(text) is not str or len(text) > MAX_INPUT_CHARS):
        raise PlanError(f"{where}: input must be a string of at most {MAX_INPUT_CHARS} characters")
    input_from = _ids(raw["input_from"], f"{where}: input_from") if has_from else ()
    if has_from and not input_from:
        raise PlanError(f"{where}: input_from is empty")
    depends = _ids(raw.get("depends_on", []), f"{where}: depends_on")
    options = raw.get("options", {})
    if type(options) is not dict or not all(
            type(v) in (str, int, bool) and type(k) is str for k, v in options.items()):
        raise PlanError(f"{where}: options must map names to strings, integers or booleans")
    timeout = raw.get("timeout", DEFAULT_TIMEOUT)
    if type(timeout) not in (int, float) or not MIN_TIMEOUT <= timeout <= MAX_TIMEOUT:
        raise PlanError(f"{where}: timeout must be {MIN_TIMEOUT}-{MAX_TIMEOUT:g} seconds")
    retries = raw.get("retries", 0)
    if type(retries) is not int or not 0 <= retries <= MAX_RETRIES:
        raise PlanError(f"{where}: retries must be an integer 0-{MAX_RETRIES}")
    accept = raw.get("accept", {})
    if type(accept) is not dict:
        raise PlanError(f"{where}: accept must be an object")
    from .verify import validate_criteria   # local: verify imports nothing from here
    try:
        validate_criteria(accept)
    except ValueError as exc:
        raise PlanError(f"{where}: accept: {exc}") from None
    deps = tuple(dict.fromkeys(input_from + depends))
    return TaskSpec(tid, agent, text if has_input else None, input_from, deps, dict(options),
                    float(timeout), retries, dict(accept))


def topological_order(tasks: List[TaskSpec]) -> Tuple[str, ...]:
    """Kahn's algorithm, taking ready tasks in file order. Raises on a cycle."""
    ids = [t.id for t in tasks]
    pending = {t.id: set(t.depends_on) for t in tasks}
    order: List[str] = []
    while pending:
        ready = [i for i in ids if i in pending and not pending[i]]
        if not ready:
            raise PlanError("dependency cycle among tasks: " + ", ".join(sorted(pending)))
        for i in ready:
            order.append(i)
            del pending[i]
        for deps in pending.values():
            deps.difference_update(ready)
    return tuple(order)


def parse_plan(obj: Any) -> Plan:
    if type(obj) is not dict:
        raise PlanError("a plan must be a JSON object")
    unknown = sorted(set(obj) - {"version", "request", "tasks"})
    if unknown:
        raise PlanError(f"unknown key {unknown[0]!r}")
    if obj.get("version") != PLAN_VERSION:
        raise PlanError(f"version must be {PLAN_VERSION}")
    request = obj.get("request", "")
    if type(request) is not str or len(request) > MAX_INPUT_CHARS:
        raise PlanError("request must be a string")
    raw_tasks = obj.get("tasks")
    if type(raw_tasks) is not list or not 1 <= len(raw_tasks) <= MAX_TASKS:
        raise PlanError(f"tasks must be a list of 1-{MAX_TASKS} tasks")
    tasks = [_task(t, i) for i, t in enumerate(raw_tasks)]
    seen = set()
    for t in tasks:
        if t.id in seen:
            raise PlanError(f"duplicate task id {t.id!r}")
        seen.add(t.id)
    for t in tasks:
        for dep in t.depends_on:
            if dep == t.id:
                raise PlanError(f"task {t.id!r} depends on itself")
            if dep not in seen:
                raise PlanError(f"task {t.id!r} depends on unknown task {dep!r}")
    return Plan(request, tuple(tasks), topological_order(tasks))


def load_plan(text: str) -> Plan:
    if len(text.encode("utf-8", "surrogatepass")) > MAX_PLAN_BYTES:
        raise PlanError(f"plan exceeds {MAX_PLAN_BYTES} bytes")
    from ..plugin_config import strict_loads
    try:
        obj = strict_loads(text)
    except (ValueError, RecursionError) as exc:
        raise PlanError(f"plan is not strict JSON: {strictjson.clip(str(exc), 200)}") from None
    return parse_plan(obj)
