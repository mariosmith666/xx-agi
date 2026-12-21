"""Agent contracts: one structured description per agent (Stage 0.4).

Derived from what each agent already declares, never from what it claims
at run time. Built-in agents may declare `role` and `output_keys` class
attributes; plugins can't (their describe reply is fixed by protocol 1),
so their role is "plugin" and their permissions are the grants recorded in
the trust file. Sharing the Agent base class gives an agent no permission:
built-ins run in the CLI process with only what their code does, plugins
only what their trust record grants inside the worker sandbox.
"""
from __future__ import annotations

from typing import Any, Dict, List

from ..registry import Registry

INPUT_SCHEMA = {"type": "string", "description": "task text (UTF-8)"}
RESULT_SCHEMA = {"output": "string", "data": "strict-JSON object", "ok": "boolean",
                 "warnings": "list of strings"}
ERROR_BEHAVIOUR = {"usage": "AgentError: invalid input or option (category invalid_input)",
                   "failure": "exception, contract violation, crash, timeout: AgentFailure "
                              "(category by kind; see orchestration.states)",
                   "no_result": "Result.ok false: ran correctly, produced nothing"}


def agent_spec(reg: Registry, name: str) -> Dict[str, Any]:
    cls = reg.agents[name]
    builtin = name in reg.builtin
    spec: Dict[str, Any] = {
        "name": name,
        "description": cls.description,
        "kind": "builtin" if builtin else "plugin",
        "role": getattr(cls, "role", "general") if builtin else "plugin",
        "input": INPUT_SCHEMA,
        "options": {k: {"describe": o.describe(), "doc": o.doc, "default": o.default}
                    for k, o in cls.options.items()},
        "output": dict(RESULT_SCHEMA),
        "output_keys": list(getattr(cls, "output_keys", ())) if builtin else [],
        "errors": ERROR_BEHAVIOUR,
    }
    if builtin:
        spec["execution"] = {"isolation": "in-process", "permissions": list(getattr(
            cls, "permissions", ())), "timeout_seconds": None}
    else:
        rec = reg.entries[name].record
        spec["execution"] = {"isolation": "worker sandbox" if rec.enforcement == "required"
                             else "worker, best-effort sandbox",
                             "permissions": sorted(rec.grants),
                             "timeout_seconds": rec.timeout_seconds, "memory_mb": rec.memory_mb}
    return spec


def all_specs(reg: Registry) -> List[Dict[str, Any]]:
    return [agent_spec(reg, n) for n in reg.agents]
