"""Operator CLI: list agents, run one, or chain several into a pipeline."""
from __future__ import annotations

import argparse
import json
import sys
from typing import Sequence

from . import __version__
from .agent import AgentError, Context, Result, available, get

EXIT_OK, EXIT_NO_RESULT, EXIT_USAGE, EXIT_ERROR = 0, 1, 2, 3


def _parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="xx", description="XX-AGI Operator CLI")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    sub.add_parser("agents", help="list available agents")

    def common(sp: argparse.ArgumentParser) -> None:
        sp.add_argument("task", nargs="*", help="task text; '-' or omitted reads stdin")
        sp.add_argument("--root", default=".", help="working directory for file agents")
        sp.add_argument("--json", action="store_true", help="emit machine-readable JSON")
        sp.add_argument("-o", "--opt", action="append", default=[], metavar="KEY=VALUE",
                        help="agent option, repeatable (e.g. -o limit=20)")

    run = sub.add_parser("run", help="run one agent")
    run.add_argument("agent")
    common(run)

    pipe = sub.add_parser("pipe", help="chain agents; each output feeds the next")
    pipe.add_argument("agents", help="comma-separated agent names, e.g. researcher,analyst")
    common(pipe)
    return p


def _read_task(parts: list[str]) -> str:
    if parts and parts != ["-"]:
        return " ".join(parts)
    if sys.stdin is None or sys.stdin.isatty():
        return ""
    return sys.stdin.read()


def _options(pairs: list[str]) -> dict[str, str]:
    opts = {}
    for pair in pairs:
        key, sep, value = pair.partition("=")
        if not sep or not key:
            raise AgentError(f"bad option {pair!r}, expected KEY=VALUE")
        opts[key] = value
    return opts


def _emit(steps: list[tuple[str, Result]], as_json: bool) -> None:
    if as_json:
        payload = [{"agent": n, "ok": r.ok, "output": r.output, "data": r.data} for n, r in steps]
        json.dump(payload if len(payload) > 1 else payload[0], sys.stdout, indent=2, default=str)
        sys.stdout.write("\n")
    elif steps[-1][1].output:
        print(steps[-1][1].output)


def main(argv: Sequence[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        if args.cmd == "agents":
            for name, cls in available().items():
                print(f"{name:<12} {cls.description}")
            return EXIT_OK

        names = [args.agent] if args.cmd == "run" else [n.strip() for n in args.agents.split(",") if n.strip()]
        if not names:
            raise AgentError("no agents given")
        agents = [get(n) for n in names]  # fail fast on unknown names
        ctx = Context(root=args.root, options=_options(args.opt))

        task = _read_task(args.task)
        for name, agent in zip(names, agents):
            result = agent.run(task, ctx)
            ctx.history.append((name, result))
            if not result.ok:
                break
            task = result.output

        _emit(ctx.history, args.json)
        if not ctx.history[-1][1].ok:
            print(f"xx: {ctx.history[-1][0]} produced no result", file=sys.stderr)
            return EXIT_NO_RESULT
        return EXIT_OK
    except AgentError as exc:
        print(f"xx: {exc}", file=sys.stderr)
        return EXIT_USAGE
    except (ValueError, OSError) as exc:
        print(f"xx: error: {exc}", file=sys.stderr)
        return EXIT_ERROR
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    sys.exit(main())
