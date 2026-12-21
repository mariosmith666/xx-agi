"""Plugin worker: runs one plugin operation in a separate, restricted process.

Started by isolation.py as

    python -I -S -B -X utf8 -X pycache_prefix=<private dir> -c <bootstrap> <import path...>

Protocol (version 1). The parent writes ONE JSON request to stdin and
closes it. The worker writes ONE JSON response to its original stdout and
exits. Everything the plugin prints (to `sys.stdout`, `sys.stderr` or file
descriptors 1 and 2) goes to stderr, which the parent keeps as bounded
diagnostics only. The worker is assumed hostile once plugin code has run:
the parent validates every response from scratch.

Request:  {"protocol": 1, "op": "describe" | "run",
           "plugin": {"name", "module", "attr"},
           "limits": {"timeout_seconds", "memory_mb"},
           "sandbox": {"read": [...], "list": [...] (listing only; optional),
                       "write": [...], "network_ports": [...] | null, "required": bool},
           "context": {"root", "temp_dir", "output_dir", "options": {...}},
           "task": str}
Response: {"protocol": 1, "ok": true, "enforcement": {...},
           "describe": {"name", "description", "options": {...}}}       (describe)
          {"protocol": 1, "ok": true, "enforcement": {...},
           "result": {"output", "data", "ok", "warnings"}}               (run)
          {"protocol": 1, "ok": false, "enforcement": {...} | null,
           "error": {"kind", "message"}}
Error kinds: request, sandbox, import, interface, init, agent_error,
exception, contract.
"""
from __future__ import annotations

import importlib
import json
import os
import sys
from typing import Any, Dict, Optional

PROTOCOL = 1
MAX_REQUEST_BYTES = 48 * 1024 * 1024  # 10M characters of task text, UTF-8, plus options


def _write_all(fd: int, data: bytes) -> None:
    view = memoryview(data)
    while view:
        n = os.write(fd, view)
        view = view[n:]


def option_spec(opt: Any) -> Dict[str, Any]:
    """Serialize a declared option. Only the built-in option types cross the
    process boundary; the parent rebuilds and re-validates them."""
    from .options import ChoiceOption, IntOption

    doc = opt.doc if type(opt.doc) is str else ""
    if type(opt) is IntOption:
        return {"type": "int", "default": opt.default, "minimum": opt.minimum,
                "maximum": opt.maximum, "doc": doc}
    if type(opt) is ChoiceOption:
        return {"type": "choice", "default": opt.default, "choices": list(opt.choices), "doc": doc}
    raise ValueError(f"option type {type(opt).__name__} is not supported for isolated plugins "
                     f"(use IntOption or ChoiceOption)")


def _handle(req: Dict[str, Any], enforcement: Dict[str, Any]) -> Dict[str, Any]:
    from .agent import AgentError, Context, validate_agent_class, validate_result
    from .strictjson import describe_exception

    def fail(kind: str, message: str, exc: Optional[BaseException] = None) -> Dict[str, Any]:
        if exc is not None:  # traceback for --debug; it goes to diagnostics, never to output
            import traceback

            try:
                traceback.print_exception(type(exc), exc, exc.__traceback__, file=sys.stderr)
            except BaseException:
                pass
        return {"protocol": PROTOCOL, "ok": False, "enforcement": enforcement,
                "error": {"kind": kind, "message": message}}

    plugin = req["plugin"]
    try:
        obj: Any = importlib.import_module(plugin["module"])
        for part in plugin["attr"].split("."):
            obj = getattr(obj, part)
    except BaseException as exc:  # SystemExit/KeyboardInterrupt from import-time code
        return fail("import", f"import error: {describe_exception(exc)}", exc)
    try:
        validate_agent_class(obj)
        if obj.name != plugin["name"]:
            raise ValueError(f"class name {obj.name!r} does not match entry-point name")
        options = {k: option_spec(v) for k, v in obj.options.items()}
        description = obj.description
    except BaseException as exc:
        msg = str(exc) if type(exc) is ValueError else describe_exception(exc)
        return fail("interface", f"invalid interface: {msg}", exc)

    if req["op"] == "describe":
        return {"protocol": PROTOCOL, "ok": True, "enforcement": enforcement,
                "describe": {"name": plugin["name"], "description": description, "options": options}}

    c = req["context"]
    try:
        agent = obj()
    except BaseException as exc:
        return fail("init", describe_exception(exc), exc)
    ctx = Context(root=c["root"], options=dict(c["options"]))
    ctx.temp_dir, ctx.output_dir = c["temp_dir"], c["output_dir"]
    try:
        result = agent.run(req["task"], ctx)
    except AgentError as exc:
        return fail("agent_error", describe_exception(exc).partition(": ")[2] or type(exc).__name__)
    except BaseException as exc:
        return fail("exception", describe_exception(exc), exc)
    try:
        result = validate_result(plugin["name"], result)
    except Exception as exc:
        return fail("contract", getattr(exc, "message", None) or describe_exception(exc))
    return {"protocol": PROTOCOL, "ok": True, "enforcement": enforcement,
            "result": {"output": result.output, "data": result.data, "ok": result.ok,
                       "warnings": result.warnings}}


def main() -> None:
    proto = os.dup(1)          # the only channel the parent reads responses from
    os.dup2(2, 1)              # plugin prints go to stderr (diagnostics)
    sys.stdout = sys.stderr
    response: Optional[Dict[str, Any]] = None
    enforcement: Optional[Dict[str, Any]] = None
    try:
        raw = sys.stdin.buffer.read(MAX_REQUEST_BYTES + 1)
        if len(raw) > MAX_REQUEST_BYTES:
            raise ValueError("request too large")
        req = json.loads(raw.decode("utf-8"))
        if type(req) is not dict or req.get("protocol") != PROTOCOL or req.get("op") not in ("describe", "run"):
            raise ValueError("unsupported request")
        lim, box = req["limits"], req["sandbox"]
        os.close(0)
        from . import sandbox

        try:
            # Order matters: derive paths while /proc is readable; lower the
            # limits, then drop the capabilities that could raise them again;
            # no-new-privileges; Landlock; finally the seccomp filter.
            runtime, optional = ([], [])
            if sandbox.landlock_abi() >= 1:
                runtime, optional = sandbox.runtime_read_paths(sys.argv[1:])
            enforcement = {"rlimits": sandbox.apply_rlimits(
                lim["timeout_seconds"] + 1, lim["memory_mb"] * 1024 * 1024, bool(box["write"]),
                nproc_fallback=not sandbox.seccomp_supported())}
            enforcement.update(sandbox.drop_capabilities())
            sandbox.set_no_new_privs()
            enforcement.update(sandbox.apply_landlock(sorted(set(box["read"]) | set(runtime)),
                                                      box["write"], box["network_ports"], optional,
                                                      list_paths=box.get("list", [])))
            enforcement.update(sandbox.apply_seccomp(box["network_ports"] is not None))
            # Signals to other processes: Landlock scoping (ABI >= 6) or the
            # seccomp self-only rule. Either one is enough; both are used where present.
            enforcement["signals"] = bool(enforcement.get("scoped") or enforcement.get("signals_self_only"))
        except Exception as exc:  # incl. SandboxError: never run a half-built sandbox
            response = {"protocol": PROTOCOL, "ok": False, "enforcement": enforcement,
                        "error": {"kind": "sandbox", "message": f"{type(exc).__name__}: {exc}"}}
        if response is None and box["required"]:
            missing = [label for key, label in (
                ("filesystem", "Landlock filesystem rules"),
                ("network", "Landlock TCP rules (ABI >= 4, Linux >= 6.7)"),
                ("seccomp", "seccomp transport and process filter (Linux x86_64)"),
                ("signals", "signal restriction (Landlock ABI >= 6 scoping or the seccomp filter)"),
                ("capabilities_dropped", "capability drop (Linux x86_64)")) if not enforcement.get(key)]
            if missing:
                response = {"protocol": PROTOCOL, "ok": False, "enforcement": enforcement,
                            "error": {"kind": "sandbox", "message":
                                      f"required isolation unavailable (Landlock ABI "
                                      f"{enforcement.get('landlock_abi', 0)}): missing "
                                      + "; ".join(missing)}}
        if response is None:
            # Import everything the worker needs before plugin code runs.
            from . import agent, options, strictjson  # noqa: F401
            response = _handle(req, enforcement)
    except BaseException as exc:
        response = {"protocol": PROTOCOL, "ok": False, "enforcement": enforcement,
                    "error": {"kind": "request", "message": f"{type(exc).__name__}: {exc}"[:2000]}}
    try:
        data = json.dumps(response, ensure_ascii=False, allow_nan=False).encode("utf-8")
    except BaseException as exc:  # validated results always encode; be safe anyway
        data = json.dumps({"protocol": PROTOCOL, "ok": False, "enforcement": None,
                           "error": {"kind": "contract",
                                     "message": f"response not encodable: {type(exc).__name__}"}}
                          ).encode("utf-8")
    try:
        sys.stderr.flush()
    except BaseException:
        pass
    _write_all(proto, data)
    os._exit(0)  # don't run plugin atexit handlers or wait for plugin threads
