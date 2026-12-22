"""Test execution requests and their validation (Stage 0.4).

Nothing here executes anything. A request is accepted only if every field
is valid and the workspace lies inside a root the operator authorized.
There is no field for a command line, an executable, environment
variables or network access: the runner supports a fixed set of
frameworks, each run in-process by the sandboxed worker.
"""
from __future__ import annotations

import os
import re
import uuid
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence, Tuple

FRAMEWORKS = ("unittest", "compileall")
PERMISSIONS = frozenset({"read_workspace", "write_workspace_copy"})
MIN_TIMEOUT, MAX_TIMEOUT, DEFAULT_TIMEOUT = 1, 600, 60
MIN_MEMORY_MB, MAX_MEMORY_MB, DEFAULT_MEMORY_MB = 128, 4096, 512
MIN_OUTPUT, MAX_OUTPUT, DEFAULT_OUTPUT = 1024, 1 << 20, 64 * 1024
MAX_TEST_NAMES = 200
_ID_RE = re.compile(r"^[a-f0-9]{32}$")
_PROJECT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")
_PATTERN_RE = re.compile(r"^[A-Za-z0-9_*?.\-\[\]]{1,64}$")
_DOTTED_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*){0,15}$")
_KEYS = {"execution_id", "project_id", "workspace", "framework", "start_dir", "pattern", "tests",
         "timeout", "memory_mb", "max_output_bytes", "permissions"}


class TestRequestError(ValueError):
    """The request is invalid or not authorized; nothing was started."""

    __test__ = False   # not a test case


@dataclass(frozen=True)
class TestPolicy:
    """What the operator authorized: workspace roots, and whether the full
    sandbox is required (it always is unless explicitly turned off for
    platforms without Landlock/seccomp, which this stage does not offer)."""
    __test__ = False
    allowed_roots: Tuple[str, ...]
    required: bool = True

    def __post_init__(self) -> None:
        if not self.allowed_roots:
            raise TestRequestError("no workspace root is authorized")
        for root in self.allowed_roots:
            if not os.path.isabs(root):
                raise TestRequestError(f"authorized root must be absolute: {root!r}")


@dataclass(frozen=True)
class TestRequest:
    __test__ = False
    execution_id: str
    project_id: str
    workspace: str          # real path, inside an authorized root
    framework: str
    start_dir: str          # relative, normalized, inside the workspace
    pattern: str
    tests: Tuple[str, ...]
    timeout: int
    memory_mb: int
    max_output_bytes: int
    permissions: Tuple[str, ...] = field(default=("read_workspace", "write_workspace_copy"))

    def to_json(self) -> Dict[str, Any]:
        return {"execution_id": self.execution_id, "project_id": self.project_id,
                "workspace": self.workspace, "framework": self.framework,
                "start_dir": self.start_dir, "pattern": self.pattern, "tests": list(self.tests),
                "timeout": self.timeout, "memory_mb": self.memory_mb,
                "max_output_bytes": self.max_output_bytes, "permissions": list(self.permissions)}


def _int(raw: Dict[str, Any], key: str, lo: int, hi: int, default: int) -> int:
    v = raw.get(key, default)
    if type(v) is not int or not lo <= v <= hi:
        raise TestRequestError(f"{key} must be an integer {lo}-{hi}")
    return v


def _inside(path: str, root: str) -> bool:
    return path == root or path.startswith(root.rstrip(os.sep) + os.sep)


def relative_path(value: Any, what: str) -> str:
    """A normalized relative path with no '..', no absolute part, no NUL."""
    if type(value) is not str or not value or len(value) > 4096 or "\0" in value:
        raise TestRequestError(f"{what} must be a non-empty relative path")
    if os.path.isabs(value) or value.startswith("~"):
        raise TestRequestError(f"{what} must be relative: {value!r}")
    norm = os.path.normpath(value)
    if norm == ".." or norm.startswith(".." + os.sep) or any(p == ".." for p in norm.split(os.sep)):
        raise TestRequestError(f"{what} leaves the workspace: {value!r}")
    return norm


def authorize_workspace(path: Any, policy: TestPolicy) -> str:
    if type(path) is not str or not path or "\0" in path:
        raise TestRequestError("workspace must be a path")
    real = os.path.realpath(path)
    if not os.path.isdir(real):
        raise TestRequestError(f"workspace is not a directory: {path!r}")
    for root in policy.allowed_roots:
        root_real = os.path.realpath(root)
        if _inside(real, root_real):
            if real == os.sep:
                break
            return real
    raise TestRequestError(f"workspace {path!r} is outside the authorized roots")


def validate_request(raw: Any, policy: TestPolicy) -> TestRequest:
    if type(raw) is not dict:
        raise TestRequestError("a test request must be an object")
    unknown = sorted(set(raw) - _KEYS)
    if unknown:
        raise TestRequestError(f"unknown field {unknown[0]!r}")
    eid = raw.get("execution_id") or uuid.uuid4().hex
    if type(eid) is not str or not _ID_RE.match(eid):
        raise TestRequestError("execution_id must be 32 lowercase hex digits")
    project = raw.get("project_id", "project")
    if type(project) is not str or not _PROJECT_RE.match(project):
        raise TestRequestError("project_id must be a short name")
    workspace = authorize_workspace(raw.get("workspace"), policy)
    framework = raw.get("framework", "unittest")
    if framework not in FRAMEWORKS:
        raise TestRequestError(f"framework must be one of {', '.join(FRAMEWORKS)}")
    start = relative_path(raw.get("start_dir", "."), "start_dir")
    if not os.path.isdir(os.path.join(workspace, start)) or not _inside(
            os.path.realpath(os.path.join(workspace, start)), workspace):
        raise TestRequestError(f"start_dir {start!r} is not a directory inside the workspace")
    pattern = raw.get("pattern", "test*.py")
    if type(pattern) is not str or not _PATTERN_RE.match(pattern):
        raise TestRequestError("pattern must be a simple file glob")
    tests = raw.get("tests", [])
    if type(tests) is not list or len(tests) > MAX_TEST_NAMES or not all(
            type(t) is str and _DOTTED_RE.match(t) for t in tests):
        raise TestRequestError(f"tests must be a list of at most {MAX_TEST_NAMES} dotted names")
    perms = raw.get("permissions", sorted(PERMISSIONS))
    if type(perms) is not list or not all(type(p) is str for p in perms):
        raise TestRequestError("permissions must be a list of strings")
    extra = sorted(set(perms) - PERMISSIONS)
    if extra:
        raise TestRequestError(f"permission {extra[0]!r} is not available to the test runner")
    return TestRequest(eid, project, workspace, framework, start, pattern, tuple(tests),
                       _int(raw, "timeout", MIN_TIMEOUT, MAX_TIMEOUT, DEFAULT_TIMEOUT),
                       _int(raw, "memory_mb", MIN_MEMORY_MB, MAX_MEMORY_MB, DEFAULT_MEMORY_MB),
                       _int(raw, "max_output_bytes", MIN_OUTPUT, MAX_OUTPUT, DEFAULT_OUTPUT),
                       tuple(sorted(set(perms))))
