"""Operator CLI: list agents and plugins, run one agent, or chain several."""
from __future__ import annotations

import argparse
import os
import sys
import traceback
from typing import Any, Dict, List, Optional, Sequence, Tuple

from . import __version__
from . import plugin_admin, plugin_config, strictjson
from .agent import AgentError, AgentFailure, ConfigError, Context, Result, validate_result
from .options import parse_pairs, resolve
from .registry import Registry, load_registry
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

    ag = sub.add_parser("agents", help="list available agents and their options")
    ag.add_argument("--json", action="store_true", help="print each agent's contract as JSON")
    plug = sub.add_parser("plugins", help="list plugins and manage trust (see docs/PLUGINS.md)")
    psub = plug.add_subparsers(dest="pcmd")
    psub.add_parser("list", help="list discovered plugins and their status (default)")
    for cmd, text in (("inspect", "show identity, fingerprint and capabilities; runs no plugin code"),
                      ("disable", "never load this plugin"),
                      ("revoke", "remove this plugin's trust record")):
        psub.add_parser(cmd, help=text).add_argument("name")
    tr = psub.add_parser("trust", help="approve a plugin, pinning its current files")
    tr.add_argument("name")
    tr.add_argument("--grant", action="append", default=[], metavar="CAP",
                    help="grant a capability the plugin declares (repeat for each)")
    tr.add_argument("--timeout", type=int, default=plugin_config.DEFAULT_TIMEOUT,
                    help=f"seconds per call, {plugin_config.MIN_TIMEOUT}-{plugin_config.MAX_TIMEOUT}")
    tr.add_argument("--memory-mb", type=int, default=plugin_config.DEFAULT_MEMORY_MB,
                    help=f"address-space limit, {plugin_config.MIN_MEMORY_MB}-{plugin_config.MAX_MEMORY_MB}")
    tr.add_argument("--output-dir", help="directory for the write_output capability")
    tr.add_argument("--port", type=int, action="append", default=[],
                    help="TCP port for the network capability (repeat for each)")
    tr.add_argument("--best-effort", action="store_true",
                    help="allow running where kernel isolation (Landlock, seccomp) is unavailable")
    rs = psub.add_parser("reset", help="clear failure counts and quarantine")
    rs.add_argument("name", nargs="?")
    rs.add_argument("--all", action="store_true", help="reset every plugin")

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

    orch = sub.add_parser("orchestrate", help="run a JSON task plan (see docs/ORCHESTRATION.md)")
    orch.add_argument("plan", help="plan file, or '-' for stdin")
    orch.add_argument("--root", default=".", help="search root for file agents")
    orch.add_argument("--json", action="store_true", help="print the full run record as JSON")
    orch.add_argument("--record", metavar="FILE",
                      help="also write the run record to FILE (must not exist)")
    orch.add_argument("--grant", metavar="PERMS",
                      help="comma-separated permissions this run grants, or 'none' "
                           "(default: all; see docs/STAGE_0_4_END_TO_END_WORKFLOWS.md)")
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
        print("no plugins installed in entry-point group xxagi.agents")
        return
    for p in reg.plugins:
        print(f"{p.name:<16} {p.status:<10} {safe_text(p.target)} [{safe_text(p.distribution)}] "
              f"{safe_text(p.detail)}")


def _show_diagnostics(reg: Registry, debug: bool) -> None:
    """Plugin worker stderr: kept apart from program output, shown only on request."""
    if not debug:
        return
    for name, text in reg.diagnostics:
        print(f"xx: --- diagnostics from plugin worker {name!r} ---", file=sys.stderr)
        for line in strictjson.clip(text, 8 * strictjson.MAX_MESSAGE_CHARS).splitlines():
            print(f"xx:   {safe_text(line)}", file=sys.stderr)


def _late_notices(reg: Registry, debug: bool) -> None:
    """Notices raised while running (e.g. a plugin was quarantined)."""
    for msg in dict.fromkeys(reg.events):
        _warn(msg)
    _show_diagnostics(reg, debug)


def _plugin_command(args: argparse.Namespace, reg: Registry) -> int:
    if args.pcmd == "inspect":
        lines = plugin_admin.inspect(reg, args.name)
    elif args.pcmd == "trust":
        lines = plugin_admin.trust(reg, args.name, args.grant, args.timeout, args.memory_mb,
                                   args.output_dir, args.port, args.best_effort)
    elif args.pcmd == "disable":
        lines = plugin_admin.disable(reg, args.name)
    elif args.pcmd == "revoke":
        lines = plugin_admin.revoke(reg, args.name)
    else:  # reset
        if bool(args.name) == bool(args.all):
            raise ConfigError("give a plugin name or --all")
        lines = plugin_admin.reset(reg, None if args.all else args.name)
    for line in lines:
        print(line)
    return EXIT_OK


def _run_pipeline(args: argparse.Namespace, reg: Registry, ctx: Context) -> None:
    names = [args.agent] if args.cmd == "run" else [n.strip() for n in args.agents.split(",")]
    if not names or any(not n for n in names):
        raise ConfigError("agent list is empty or contains an empty name")
    if len(names) > MAX_PIPELINE:
        raise ConfigError(f"pipelines are limited to {MAX_PIPELINE} agents")
    for n in names:  # resolve (and, for plugins, register) every name before running anything
        reg.ensure(n)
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
        except AgentFailure:  # already classified (isolated plugins)
            raise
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


def _read_plan(path: str) -> str:
    if path == "-":
        text = _read_task(["-"])
    else:
        try:
            with open(path, "rb") as fh:
                data = fh.read(MAX_INPUT_BYTES + 1)
        except OSError as exc:
            raise ConfigError(f"cannot read plan {safe_text(path)!r}: {exc.strerror}") from None
        if len(data) > MAX_INPUT_BYTES:
            raise ConfigError(f"plan exceeds {MAX_INPUT_BYTES} bytes")
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError:
            raise ConfigError("plan is not UTF-8") from None
    return text


def _write_record(path: str, text: str) -> None:
    """Write a new file only (O_EXCL), mode 0600: never replace an existing file."""
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
    except FileExistsError:
        raise ConfigError(f"record file {safe_text(path)!r} already exists") from None
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(text + "\n")


def _orchestrate(args: argparse.Namespace, reg: Registry) -> int:
    from .orchestration import CancelToken, Orchestrator, PlanError, load_plan
    from .orchestration.permissions import parse_grants

    try:
        grants = parse_grants(args.grant)
    except ValueError as exc:
        raise ConfigError(f"invalid --grant: {exc}") from None
    try:
        plan = load_plan(_read_plan(args.plan))
    except PlanError as exc:
        raise ConfigError(f"invalid plan: {exc}") from None
    if args.record and os.path.lexists(args.record):
        raise ConfigError(f"record file {safe_text(args.record)!r} already exists")
    cancel = CancelToken()
    try:
        run = Orchestrator(reg, root=args.root, grants=grants).run(plan, cancel)
    except KeyboardInterrupt:
        return EXIT_INTERRUPT
    record = run.to_json()
    text = strictjson.dumps(record, indent=2)
    if args.record:
        _write_record(args.record, text)
    if args.json:
        sys.stdout.write(text + "\n")
    else:
        for tid in run.plan.order:
            t = run.tasks[tid]
            extra = f" {t.error['category']}: {t.error['message']}" if t.error else ""
            tries = f" ({len(t.attempts)} attempts)" if len(t.attempts) > 1 else ""
            print(f"{tid:<16} {t.agent:<12} {t.state}{tries}{safe_text(extra)}", file=sys.stderr)
        for f in run.findings:
            if f["severity"] != "info":
                print(f"xx: critic ({f['severity']}): {f['task']}: {safe_text(f['message'])}",
                      file=sys.stderr)
        final = run.final
        if final is not None and final.result is not None and final.state == "COMPLETED":
            print(final.result.output)
    _late_notices(reg, args.debug)
    if run.state == "COMPLETED":
        return EXIT_OK
    if run.error and run.error.get("category") == "invalid_input" and not any(
            t.attempts for t in run.tasks.values()):
        print(f"xx: invalid plan: {safe_text(run.error['message'])}", file=sys.stderr)
        return EXIT_USAGE
    print(f"xx: run {run.state.lower()}: {safe_text((run.error or {}).get('message', ''))}",
          file=sys.stderr)
    return EXIT_ERROR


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
    reg: Optional[Registry] = None
    try:
        reg = load_registry()
        if args.cmd == "plugins" and args.pcmd not in (None, "list"):
            return _plugin_command(args, reg)
        if args.cmd == "agents":
            reg.ensure_all()  # failures become warnings via problems()
        for msg in reg.problems():
            _warn(msg)
        if args.cmd == "agents" and args.json:
            from .orchestration.contracts import all_specs
            _dump(all_specs(reg))
            _late_notices(reg, args.debug)
            return EXIT_OK
        if args.cmd == "agents":
            _list_agents(reg)
            _late_notices(reg, args.debug)
            return EXIT_OK
        if args.cmd == "plugins":
            _list_plugins(reg)
            return EXIT_OK

        if args.cmd == "orchestrate":
            return _orchestrate(args, reg)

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
        _late_notices(reg, args.debug)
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
        elif exc.diagnostics and not args.debug:
            print("xx: rerun with --debug to see the plugin worker's diagnostics", file=sys.stderr)
        if reg is not None:
            _late_notices(reg, args.debug)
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
