"""Component permissions (Stage 0.4).

Every component has a role and a permission ceiling. An agent's declared
permissions (built-ins: the `permissions` class attribute; plugins: the
grants in their trust record) must lie within its role's ceiling, and
within what the operator granted for this run. The engine checks this
before an agent runs; a task that needs more fails with
`permission_denied` and never runs.

What enforcement means here, per kind of component:
  * plugins: the worker sandbox enforces their grants (Landlock, seccomp);
    this check only stops them from being dispatched without the grant.
  * the test runner: enforced by its own request validation and worker
    sandbox (see xxagi.testrunner).
  * built-in agents run in the CLI process. The engine withholds what it
    controls (no project root in the Context without read_root; the Coder
    refuses to run without a root), but in-process code is trusted code:
    the engine cannot stop a built-in from doing what its own code does.
"""
from __future__ import annotations

from typing import Any, Dict, FrozenSet, Iterable, Optional, Tuple

READ_ROOT = "read_root"
EDIT_COPY = "edit_workspace_copy"
SUBMIT_TESTS = "submit_tests"
CALL_MODEL = "call_model"
READ_RESULTS = "read_results"
DISPATCH = "dispatch"
READ_WORKSPACE = "read_workspace"
WRITE_WORKSPACE_COPY = "write_workspace_copy"
# Plugin grants (see plugin_config): read_root, temp_storage, write_output, network.
PLUGIN_GRANTS = frozenset({"read_root", "temp_storage", "write_output", "network"})

ROLE_CEILING: Dict[str, FrozenSet[str]] = {
    "orchestrator": frozenset({DISPATCH, READ_RESULTS}),
    "coder": frozenset({READ_ROOT, EDIT_COPY, SUBMIT_TESTS, CALL_MODEL}),
    "test_runner": frozenset({READ_WORKSPACE, WRITE_WORKSPACE_COPY}),
    "researcher": frozenset({READ_ROOT}),
    "analyst": frozenset(),
    "critic": frozenset({READ_RESULTS}),
    "verifier": frozenset({READ_RESULTS}),
    "general": frozenset(),
    "plugin": PLUGIN_GRANTS,
}
# What a run grants unless the operator narrows it.
DEFAULT_GRANTS: FrozenSet[str] = frozenset({READ_ROOT, EDIT_COPY, SUBMIT_TESTS, CALL_MODEL,
                                            "temp_storage", "write_output", "network"})


class PermissionDenied(Exception):
    pass


def required(registry: Any, agent: str) -> Tuple[str, FrozenSet[str]]:
    """(role, permissions) as declared, never as claimed at run time."""
    cls = registry.agents[agent]
    if agent in registry.builtin:
        role = getattr(cls, "role", "general")
        perms = frozenset(getattr(cls, "permissions", ()))
    else:
        role = "plugin"
        entry = registry.entries.get(agent)
        perms = frozenset(entry.record.grants) if entry is not None else frozenset()
    return role, perms


def check(registry: Any, agent: str, granted: Iterable[str]) -> Tuple[str, FrozenSet[str]]:
    role, perms = required(registry, agent)
    ceiling = ROLE_CEILING.get(role)
    if ceiling is None:
        raise PermissionDenied(f"agent {agent!r} has unknown role {role!r}")
    beyond = sorted(perms - ceiling)
    if beyond:
        raise PermissionDenied(f"agent {agent!r} declares {', '.join(beyond)}, beyond the "
                               f"{role} role's permissions")
    missing = sorted(perms - frozenset(granted))
    if missing:
        raise PermissionDenied(f"agent {agent!r} needs {', '.join(missing)}, not granted for this run")
    return role, perms


def parse_grants(text: Optional[str]) -> FrozenSet[str]:
    """`--grant` value: comma-separated permission names, or 'none'."""
    if text is None:
        return DEFAULT_GRANTS
    if text.strip() == "none":
        return frozenset()
    names = frozenset(p.strip() for p in text.split(",") if p.strip())
    known = DEFAULT_GRANTS
    unknown = sorted(names - known)
    if unknown:
        raise ValueError(f"unknown permission {unknown[0]!r} (known: {', '.join(sorted(known))})")
    return names
