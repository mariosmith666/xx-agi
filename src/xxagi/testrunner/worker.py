"""Test-runner worker: runs one test framework over a workspace copy, sandboxed.

Started by isolation.exchange(worker="testrun") exactly like the plugin
worker (`python -I -S -B`, empty environment, own session, pipes) and
sandboxed by the same sequence: rlimits, capability drop,
no-new-privileges, Landlock (read: the interpreter's runtime, the xxagi
package, the workspace copy; write: the copy only; no network), seccomp
(no sockets except AF_UNIX pairs, no process creation, no signals or
changes to other processes, no namespaces). If any required layer is
missing it refuses to run anything (`sandbox` error).

The code under test runs in this process. Its stdout and stderr go to the
parent's bounded diagnostics channel. The response has the plugin
protocol's "result" shape and is re-validated by the parent. Code under
test could forge it: results are only as trustworthy as that code.
"""
from __future__ import annotations

import json
import os
import sys
import time
from typing import Any, Dict, List, Optional

PROTOCOL = 1
MAX_REQUEST_BYTES = 1 << 20
MAX_LISTED = 50
MAX_TRACE_CHARS = 4000


def _clip(text: str, n: int) -> str:
    return text if len(text) <= n else text[:n] + f"... [{len(text) - n} more characters]"


def _run_unittest(spec: Dict[str, Any]) -> Dict[str, Any]:
    import unittest

    ws = spec["workspace"]
    os.chdir(ws)
    sys.path.insert(0, ws)
    loader = unittest.TestLoader()
    if spec["tests"]:
        suite = loader.loadTestsFromNames(spec["tests"])
    else:
        suite = loader.discover(os.path.join(ws, spec["start_dir"]), pattern=spec["pattern"],
                                top_level_dir=ws)
    started = time.monotonic()
    result = unittest.TextTestRunner(stream=sys.stderr, verbosity=2).run(suite)

    def listed(items: List[Any]) -> List[Dict[str, str]]:
        return [{"id": t.id() if hasattr(t, "id") else str(t), "detail": _clip(str(d), MAX_TRACE_CHARS)}
                for t, d in items[:MAX_LISTED]]

    return {"framework": "unittest", "tests_run": result.testsRun,
            "failures": listed(result.failures), "errors": listed(result.errors),
            "failures_total": len(result.failures), "errors_total": len(result.errors),
            "skipped": len(result.skipped), "expected_failures": len(result.expectedFailures),
            "unexpected_successes": len(result.unexpectedSuccesses),
            "successful": result.wasSuccessful(), "seconds": round(time.monotonic() - started, 3)}


def _run_compileall(spec: Dict[str, Any]) -> Dict[str, Any]:
    """Syntax check: compile every .py file under start_dir; nothing is imported or written."""
    ws = spec["workspace"]
    base = os.path.join(ws, spec["start_dir"])
    checked, problems = 0, []
    for top, dirs, files in os.walk(base):
        dirs[:] = sorted(d for d in dirs if d != "__pycache__")
        for name in sorted(files):
            if not name.endswith(".py"):
                continue
            path = os.path.join(top, name)
            checked += 1
            try:
                with open(path, "rb") as fh:
                    compile(fh.read(), os.path.relpath(path, ws), "exec", dont_inherit=True)
            except (SyntaxError, ValueError) as exc:
                problems.append({"id": os.path.relpath(path, ws),
                                 "detail": _clip(f"{type(exc).__name__}: {exc}", MAX_TRACE_CHARS)})
    return {"framework": "compileall", "tests_run": checked, "failures": problems[:MAX_LISTED],
            "errors": [], "failures_total": len(problems), "errors_total": 0, "skipped": 0,
            "expected_failures": 0, "unexpected_successes": 0, "successful": not problems,
            "seconds": 0.0}


def main() -> None:
    proto = os.dup(1)
    os.dup2(2, 1)
    sys.stdout = sys.stderr
    enforcement: Optional[Dict[str, Any]] = None
    response: Optional[Dict[str, Any]] = None

    def error(kind: str, message: str) -> Dict[str, Any]:
        return {"protocol": PROTOCOL, "ok": False, "enforcement": enforcement,
                "error": {"kind": kind, "message": message[:2000]}}

    try:
        raw = sys.stdin.buffer.read(MAX_REQUEST_BYTES + 1)
        if len(raw) > MAX_REQUEST_BYTES:
            raise ValueError("request too large")
        req = json.loads(raw.decode("utf-8"))
        if type(req) is not dict or req.get("protocol") != PROTOCOL or req.get("op") != "test":
            raise ValueError("unsupported request")
        lim, box, spec = req["limits"], req["sandbox"], req["test"]
        os.close(0)
        from .. import sandbox
        try:
            runtime, optional = ([], [])
            if sandbox.landlock_abi() >= 1:
                runtime, optional = sandbox.runtime_read_paths(sys.argv[1:])
            enforcement = {"rlimits": sandbox.apply_rlimits(
                lim["timeout_seconds"] + 1, lim["memory_mb"] * 1024 * 1024, True,
                nproc_fallback=not sandbox.seccomp_supported())}
            enforcement.update(sandbox.drop_capabilities())
            sandbox.set_no_new_privs()
            enforcement.update(sandbox.apply_landlock(
                sorted(set(box["read"]) | set(runtime)), box["write"], None, optional,
                list_paths=box.get("list", [])))
            enforcement.update(sandbox.apply_seccomp(False))
            enforcement["signals"] = bool(enforcement.get("scoped") or enforcement.get("signals_self_only"))
        except Exception as exc:
            response = error("sandbox", f"{type(exc).__name__}: {exc}")
        if response is None and box["required"]:
            missing = [label for key, label in (
                ("filesystem", "Landlock filesystem rules"),
                ("seccomp", "seccomp filter (Linux x86_64)"),
                ("signals", "signal restriction"),
                ("capabilities_dropped", "capability drop (Linux x86_64)")) if not enforcement.get(key)]
            if missing:
                response = error("sandbox", "required isolation unavailable: missing "
                                 + "; ".join(missing))
        if response is None:
            run = _run_unittest if spec["framework"] == "unittest" else _run_compileall
            try:
                data = run(spec)
            except BaseException as exc:   # discovery or the code under test broke the runner
                response = error("exception", f"{type(exc).__name__}: {exc}")
            else:
                summary = (f"{data['framework']}: {data['tests_run']} run, "
                           f"{data['failures_total']} failures, {data['errors_total']} errors, "
                           f"{data['skipped']} skipped")
                response = {"protocol": PROTOCOL, "ok": True, "enforcement": enforcement,
                            "result": {"output": summary, "data": data, "ok": data["successful"],
                                       "warnings": []}}
    except BaseException as exc:
        response = error("request", f"{type(exc).__name__}: {exc}")
    try:
        sys.stderr.flush()
    except BaseException:
        pass
    try:
        out = json.dumps(response, ensure_ascii=False, allow_nan=False).encode("utf-8")
    except BaseException as exc:
        out = json.dumps(error("contract", f"response not encodable: {type(exc).__name__}")).encode()
    view = memoryview(out)
    while view:
        view = view[os.write(proto, view):]
    os._exit(0)
