"""Parent side of the sandboxed test runner (Stage 0.4).

run_tests(): validate -> copy the workspace into a private run directory ->
start the sandboxed worker through isolation.exchange (the same supervision
as plugins: wall-clock deadline, response and diagnostics caps, write
limit sampling, process-group kill, cleanup) -> re-validate what the
worker reported -> verify the run directory is gone.

TestRunnerClient: the interface agents use. submit() returns an execution
id at once and runs the request in the background; status(), result()
and cancel() take that id. An agent never receives the policy or the
ability to choose what executes: only a validated request reaches a
worker.
"""
from __future__ import annotations

import os
import tempfile
import threading
import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from .. import isolation, strictjson
from ..integrity import import_read_paths
from .request import TestPolicy, TestRequest, TestRequestError, validate_request
from .workspace import WorkspaceError, copy_workspace

STATUSES = ("passed", "failed", "no_tests", "error", "timeout", "cancelled", "rejected",
            "sandbox_error", "resource_limit")
_SRC = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


@dataclass
class TestReport:
    __test__ = False
    execution_id: str
    status: str
    message: str = ""
    tests_run: int = 0
    failures: List[Dict[str, str]] = field(default_factory=list)
    errors: List[Dict[str, str]] = field(default_factory=list)
    failures_total: int = 0
    errors_total: int = 0
    skipped: int = 0
    framework: str = ""
    duration: float = 0.0
    output: str = ""                 # test stdout+stderr, clipped; untrusted data
    output_truncated: bool = False
    excluded: List[List[str]] = field(default_factory=list)
    enforcement: Dict[str, Any] = field(default_factory=dict)
    cleanup: str = "not started"     # removed | left: PATH | not started

    @property
    def passed(self) -> bool:
        return self.status == "passed"

    def to_json(self) -> Dict[str, Any]:
        return {"execution_id": self.execution_id, "status": self.status, "message": self.message,
                "framework": self.framework, "tests_run": self.tests_run,
                "failures": self.failures, "errors": self.errors,
                "failures_total": self.failures_total, "errors_total": self.errors_total,
                "skipped": self.skipped, "duration": round(self.duration, 3),
                "output": self.output, "output_truncated": self.output_truncated,
                "excluded": self.excluded, "enforcement": self.enforcement,
                "cleanup": self.cleanup,
                "note": "test output is untrusted data; code under test runs in the worker "
                        "and could misreport its own results"}


def _int(d: Dict[str, Any], key: str, hi: int = 10 ** 9) -> int:
    v = d.get(key)
    if type(v) is not int or not 0 <= v <= hi:
        raise ValueError(f"{key} is not a count")
    return v


def _items(d: Dict[str, Any], key: str) -> List[Dict[str, str]]:
    v = d.get(key)
    if type(v) is not list or len(v) > 50:
        raise ValueError(f"{key} is not a list of at most 50 items")
    out = []
    for item in v:
        if type(item) is not dict or type(item.get("id")) is not str or type(item.get("detail")) is not str:
            raise ValueError(f"{key} has a malformed item")
        out.append({"id": strictjson.clip(item["id"], 500), "detail": strictjson.clip(item["detail"], 4000)})
    return out


def _clip_bytes(text: str, limit: int) -> (str, bool):
    data = text.encode("utf-8", "replace")
    if len(data) <= limit:
        return text, False
    return data[:limit].decode("utf-8", "ignore"), True


def _worker_request(req: TestRequest, copy: str, policy: TestPolicy) -> Dict[str, Any]:
    read, listing = import_read_paths([_SRC])
    return {"protocol": 1, "op": "test",
            "limits": {"timeout_seconds": req.timeout, "memory_mb": req.memory_mb},
            "sandbox": {"read": sorted(set(read) | {copy}), "list": sorted(set(listing)),
                        "write": [copy], "network_ports": None, "required": policy.required},
            "test": {"framework": req.framework, "workspace": copy, "start_dir": req.start_dir,
                     "pattern": req.pattern, "tests": list(req.tests)}}


def run_tests(raw: Any, policy: TestPolicy, cancel: Any = None) -> TestReport:
    """Run one validated request. Never raises for test or worker failures;
    the status says what happened."""
    eid = raw.get("execution_id") if isinstance(raw, dict) and isinstance(
        raw.get("execution_id"), str) else ""
    try:
        req = validate_request(raw, policy)
    except TestRequestError as exc:
        return TestReport(eid or "-", "rejected", str(exc))
    report = TestReport(req.execution_id, "error", framework=req.framework)
    started = time.monotonic()
    run_dir = tempfile.mkdtemp(prefix="xxagi-testrun-")
    report.cleanup = f"left: {run_dir}"
    try:
        try:
            snap = copy_workspace(req.workspace, parent=run_dir, prefix="ws-")
        except (WorkspaceError, OSError) as exc:
            report.status, report.message = "rejected", f"workspace not copied: {exc}"
            return report
        report.excluded = [list(e) for e in snap.excluded]
        diagnostics = ""
        try:
            reply = isolation.exchange(_worker_request(req, snap.root, policy), timeout=req.timeout + 5,
                                       import_path=[_SRC], temp_dir=run_dir, watch=[run_dir],
                                       worker="testrun", cancel=cancel)
        except isolation.WorkerError as exc:
            diagnostics = exc.diagnostics
            report.message = exc.message
            report.status = {"timeout": "timeout", "cancelled": "cancelled"}.get(exc.kind, "error")
            if exc.kind == "crash" and ("limit" in exc.message or "SIGXCPU" in exc.message
                                        or "SIGXFSZ" in exc.message or "SIGKILL" in exc.message):
                report.status = "resource_limit"
        else:
            diagnostics = reply.diagnostics
            resp = reply.response
            report.enforcement = {k: resp.get("enforcement", {}).get(k) for k in (
                "landlock_abi", "filesystem", "seccomp", "signals", "capabilities_dropped",
                "other_processes_unchangeable")} if resp.get("enforcement") else {}
            if not resp["ok"]:
                kind = resp["error"]["kind"]
                report.status = "sandbox_error" if kind == "sandbox" else "error"
                report.message = strictjson.clip(resp["error"]["message"], 2000)
            else:
                try:
                    data = resp["result"]["data"]
                    report.tests_run = _int(data, "tests_run")
                    report.failures = _items(data, "failures")
                    report.errors = _items(data, "errors")
                    report.failures_total = _int(data, "failures_total")
                    report.errors_total = _int(data, "errors_total")
                    report.skipped = _int(data, "skipped")
                    successful = data.get("successful")
                    if type(successful) is not bool:
                        raise ValueError("successful is not a boolean")
                except ValueError as exc:
                    report.status, report.message = "error", f"malformed worker report: {exc}"
                else:
                    bad = report.failures_total or report.errors_total or not successful
                    report.status = ("failed" if bad else "no_tests" if report.tests_run == 0
                                     else "passed")
                    report.message = resp["result"]["output"][:500]
        report.output, report.output_truncated = _clip_bytes(diagnostics, req.max_output_bytes)
        if "more bytes of diagnostics dropped]" in diagnostics:
            report.output_truncated = True
        return report
    finally:
        report.duration = time.monotonic() - started
        isolation._remove_tree(run_dir)   # exchange removes it too; this covers early returns
        report.cleanup = "removed" if not os.path.lexists(run_dir) else f"left: {run_dir}"


class _Cancel:
    def __init__(self) -> None:
        self.cancelled = False


@dataclass
class _Execution:
    thread: threading.Thread
    cancel: _Cancel
    report: Optional[TestReport] = None


class TestRunnerClient:
    """The documented interface between agents and the test runner."""
    __test__ = False

    MAX_CONCURRENT = 2

    def __init__(self, policy: TestPolicy):
        self._policy = policy
        self._runs: Dict[str, _Execution] = {}
        self._lock = threading.Lock()

    def submit(self, raw: Dict[str, Any]) -> str:
        """Start a run; returns its execution id. Invalid requests still get
        an id, and a 'rejected' report, without starting a worker."""
        import uuid
        request = dict(raw)
        request.setdefault("execution_id", uuid.uuid4().hex)
        eid = request["execution_id"]
        if not isinstance(eid, str):
            eid = uuid.uuid4().hex
            request["execution_id"] = eid
        with self._lock:
            if eid in self._runs:
                raise TestRequestError(f"execution id {eid} already used")
            if sum(1 for r in self._runs.values() if r.thread.is_alive()) >= self.MAX_CONCURRENT:
                raise TestRequestError("too many test runs in progress")
            cancel = _Cancel()
            ex = _Execution(threading.Thread(target=lambda: None), cancel)

            def target() -> None:
                ex.report = run_tests(request, self._policy, cancel)

            ex.thread = threading.Thread(target=target, name=f"xxagi-testrun-{eid[:8]}", daemon=True)
            self._runs[eid] = ex
            ex.thread.start()
        return eid

    def status(self, eid: str) -> str:
        ex = self._runs.get(eid)
        if ex is None:
            return "unknown"
        if ex.thread.is_alive():
            return "cancelling" if ex.cancel.cancelled else "running"
        return ex.report.status if ex.report else "error"

    def result(self, eid: str, timeout: Optional[float] = None) -> Optional[TestReport]:
        ex = self._runs.get(eid)
        if ex is None:
            return None
        ex.thread.join(timeout)
        return None if ex.thread.is_alive() else ex.report

    def cancel(self, eid: str) -> bool:
        ex = self._runs.get(eid)
        if ex is None or not ex.thread.is_alive():
            return False
        ex.cancel.cancelled = True
        return True

    def run(self, raw: Dict[str, Any]) -> TestReport:
        """submit + wait. The runner's own timeout bounds the wait."""
        eid = self.submit(raw)
        report = self.result(eid)
        assert report is not None
        return report
