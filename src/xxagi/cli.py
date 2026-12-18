"""Operator CLI: list agents and plugins, run one agent, or chain several."""
from __future__ import annotations

import argparse
import os
import sys
import traceback
from typing import Any, Dict, List, Optional, Sequence, Tuple

from . import __version__
from . import strictjson
from .agent import AgentError, AgentFailure, ConfigError, Context, Result, validate_result
from .options import parse_pairs, resolve
from .registry import TRUST_ENV, Registry, load_registry
from .sanitize import safe_text
from .strictjson import describe_exception, type_name

EXIT_OK, EXIT_NO_RESULT, EXIT_USAGE, EXIT_ERROR = 0, 1, 2, 3
EXIT_BROKEN_PIPE, EXIT_INTERRUPT = 141, 130
MAX_INPUT_BYTES = 10_000_000
MAX_PIPELINE = 16


class _Stop(Exception):
    """Pipeline ended without a usable result (exit 1)."""


def _parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="xx", description="XX-AGI Operator CLI")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    p.add_argument("--debug", action="store_true", help="print tracebacks for agent failures")
    sub = p.add_subparsers(dest="cmd", required=True)

    sub.add_parser("agents", help="list available agents and their options")
    sub.add_parser("plugins", help=f"list discovered plugins and trust status ({TRUST_ENV})")

    def common(sp: argparse.ArgumentParser) -> None:
        sp.add_argument("task", nargs="*", help="task text; '-' or omitted reads stdin")
        sp.add_argument("--root", default=".", help="search root for file agents")
        sp.add_argument("--json", action="store_true", help="emit machine-readable JSON")
        sp.add_argument("-o", "--opt", action="append", default=[], metavar="KEY=VALUE",
                        help="agent option, repeatable (e.g. -o limit=20); see `xx agents`")

    run = sub.add_parser("run", help="run one agent")
    run.add_argument("agent")
    common(run)

    pipe = sub.add_parser("pipe", help="chain agents; each output feeds the next")
    pipe.add_argument("agents", help="comma-separated agent names, e.g. researcher,analyst")
    common(pipe)
    return p


def _read_task(parts: List[str]) -> str:
    if parts and parts != ["-"]:
        text = " ".join(parts)
        if len(text.encode("utf-8", "surrogatepass")) > MAX_INPUT_BYTES:
            raise ConfigError(f"input exceeds {MAX_INPUT_BYTES} bytes")
        return text
    stdin = sys.stdin
    if stdin is None or stdin.isatty():
        return ""
    buffer = getattr(stdin, "buffer", None)
    if buffer is not None:
        data = buffer.read(MAX_INPUT_BYTES + 1)
        if len(data) > MAX_INPUT_BYTES:
            raise ConfigError(f"input exceeds {MAX_INPUT_BYTES} bytes")
        return data.decode("utf-8", errors="replace")
    text = stdin.read(MAX_INPUT_BYTES + 1)
    if len(text) > MAX_INPUT_BYTES:
        raise ConfigError(f"input exceeds {MAX_INPUT_BYTES} bytes")
    return text


def _step_json(name: str, r: Result) -> Dict[str, Any]:
    return {"agent": name, "ok": r.ok, "output": r.output, "data": r.data, "warnings": r.warnings}


def _dump(obj: Any) -> None:
    """Write strict JSON. The document is fully serialized before anything is
    written, so a failure never leaves partial JSON on stdout."""
    text = strictjson.dumps(obj, indent=2)
    sys.stdout.write(text + "\n")


def _emit(steps: List[Tuple[str, Result]], as_json: bool) -> None:
    if as_json:
        payload = [_step_json(n, r) for n, r in steps]
        _dump(payload if len(payload) > 1 else payload[0])
    elif steps and steps[-1][1].output:
        print(steps[-1][1].output)


def _warn(msg: str) -> None:
    print(f"xx: warning: {safe_text(msg)}", file=sys.stderr)


def _list_agents(reg: Registry) -> None:
    for name, cls in reg.agents.items():
        tag = "" if name in reg.builtin else " [plugin]"
        print(f"{name:<12} {safe_text(cls.description or '(no description)')}{tag}")
        for key, opt in cls.options.items():
            print(f"{'':<12}   -o {key}=...  {opt.describe()}; {safe_text(opt.doc)}")


def _list_plugins(reg: Registry) -> None:
    if not reg.plugins:
        print(f"no plugins installed in entry-point group xxagi.agents ({TRUST_ENV} empty)"
              if not os.environ.get(TRUST_ENV) else "no matching plugins installed")
        return
    for p in reg.plugins:
        print(f"{p.name:<16} {p.status:<10} {safe_text(p.target)} [{safe_text(p.distribution)}] "
              f"{safe_text(p.detail)}")


def _run_pipeline(args: argparse.Namespace, reg: Registry, ctx: Context) -> None:
    names = [args.agent] if args.cmd == "run" else [n.strip() for n in args.agents.split(",")]
    if not names or any(not n for n in names):
        raise ConfigError("agent list is empty or contains an empty name")
    if len(names) > MAX_PIPELINE:
        raise ConfigError(f"pipelines are limited to {MAX_PIPELINE} agents")
    for n in names:  # resolve every name before running anything
        if n not in reg.agents:
            reg.instantiate(n)  # raises AgentError with the list of known agents
    raw = parse_pairs(args.opt)
    parsed = resolve(raw, [(n, reg.agents[n]) for n in names])
    agents = [reg.instantiate(n) for n in names]

    task = _read_task(args.task)
    for i, (name, agent) in enumerate(zip(names, agents)):
        ctx.options = {**raw, **parsed[name]}
        try:
            result = agent.run(task, ctx)
        except AgentError as exc:
            msg = describe_exception(exc).partition(": ")[2] or type_name(exc)
            raise AgentError(f"{name}: {msg}") from exc
        except (Exception, SystemExit) as exc:  # SystemExit: a plugin must not end the process
            raise AgentFailure(name, "exception", describe_exception(exc), exc) from exc
        result = validate_result(name, result)
        ctx.history.append((name, result))
        for w in result.warnings:
            _warn(f"{name}: {w}")
        if not result.ok:
            raise _Stop(f"{name} produced no result")
        if i < len(agents) - 1 and not result.output.strip():
            raise _Stop(f"{name} produced empty output; nothing to pass to {names[i + 1]}")
        task = result.output


def _error_json(ctx: Optional[Context], kind: str, message: str, agent: Optional[str] = None) -> None:
    # Messages are already clipped at their source; this is only a safety net.
    error = {"type": kind, "agent": agent,
             "message": strictjson.clip(message, 4 * strictjson.MAX_MESSAGE_CHARS)}
    steps = [_step_json(n, r) for n, r in ctx.history] if ctx else []
    try:
        text = strictjson.dumps({"ok": False, "error": error, "steps": steps}, indent=2)
    except strictjson.StrictJSONError as exc:
        # Completed steps are too large for the JSON limit, or were mutated
        # after validation. Report the error without them.
        text = strictjson.dumps({"ok": False, "error": error, "steps": [],
                                 "steps_omitted": strictjson.clip(exc.reason)}, indent=2)
    sys.stdout.write(text + "\n")


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = _parser().parse_args(argv)
    as_json = getattr(args, "json", False)
    ctx: Optional[Context] = None
    try:
        reg = load_registry()
        for msg in reg.problems():
            _warn(msg)
        if args.cmd == "agents":
            _list_agents(reg)
            return EXIT_OK
        if args.cmd == "plugins":
            _list_plugins(reg)
            return EXIT_OK

        ctx = Context(root=args.root)
        try:
            _run_pipeline(args, reg, ctx)
        except _Stop as stop:
            if as_json:
                _emit(ctx.history, True) if ctx.history else _error_json(ctx, "no_result", str(stop))
            elif ctx.history and ctx.history[-1][1].output:
                print(ctx.history[-1][1].output)
            print(f"xx: {safe_text(str(stop))}", file=sys.stderr)
            return EXIT_NO_RESULT
        _emit(ctx.history, as_json)
        return EXIT_OK
    except AgentError as exc:
        msg = safe_text(str(exc))
        if as_json:
            _error_json(ctx, "config" if isinstance(exc, ConfigError) else "usage", msg)
        print(f"xx: {msg}", file=sys.stderr)
        return EXIT_USAGE
    except AgentFailure as exc:
        msg = safe_text(str(exc))
        if as_json:
            _error_json(ctx, f"agent_{exc.kind}", safe_text(exc.message), exc.agent)
        print(f"xx: {msg}", file=sys.stderr)
        if args.debug and exc.cause is not None:
            traceback.print_exception(type(exc.cause), exc.cause, exc.cause.__traceback__)
        elif exc.cause is not None:
            print("xx: rerun with --debug for a traceback", file=sys.stderr)
        return EXIT_ERROR
    except strictjson.StrictJSONError as exc:
        # Data that passed validation became invalid before output (e.g. an
        # agent kept and mutated a reference). Nothing was written to stdout.
        hint = "; reduce the output (e.g. a lower -o limit) or use text mode" \
            if "limit" in exc.reason and "byte" in exc.reason else ""
        msg = safe_text(strictjson.clip(f"JSON output rejected: {exc}{hint}"))
        if as_json:
            sys.stdout.write(strictjson.dumps(
                {"ok": False, "error": {"type": "serialization", "agent": None, "message": msg},
                 "steps": []}, indent=2) + "\n")
        print(f"xx: {msg}", file=sys.stderr)
        return EXIT_ERROR
    except BrokenPipeError:
        try:  # downstream closed (e.g. `| head`): exit quietly
            devnull = os.open(os.devnull, os.O_WRONLY)
            os.dup2(devnull, sys.stdout.fileno())
        except (OSError, ValueError):
            pass
        return EXIT_BROKEN_PIPE
    except OSError as exc:
        msg = safe_text(f"{type(exc).__name__}: {exc}")
        if as_json:
            _error_json(ctx, "os_error", msg)
        print(f"xx: error: {msg}", file=sys.stderr)
        return EXIT_ERROR
    except KeyboardInterrupt:
        return EXIT_INTERRUPT


if __name__ == "__main__":
    sys.exit(main())
