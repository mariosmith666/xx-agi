# xx-agi
Specialized multi-agent architecture and implementation for advanced AI systems (XX-AGI). Includes Operator CLI, Researcher, Analyst, and related components.

**Status: Stage 0.2.2.1 (hardening release). Experimental, not production-ready, not sandboxed.**
Read [docs/SECURITY_MODEL.md](docs/SECURITY_MODEL.md) before enabling any plugin.

| Document | Contents |
|---|---|
| [docs/STAGE_0_2_2_1_REPORT.md](docs/STAGE_0_2_2_1_REPORT.md) | Stage 0.2.2.1: bounded serializer options, exact integer sizes |
| [docs/STAGE_0_2_2_REPORT.md](docs/STAGE_0_2_2_REPORT.md) | Stage 0.2.2: strict JSON resource bounds (16 MiB limit) |
| [docs/STAGE_0_2_1_REPORT.md](docs/STAGE_0_2_1_REPORT.md) | Stage 0.2.1: strict JSON contract fix |
| [docs/STAGE_0_2_REPORT.md](docs/STAGE_0_2_REPORT.md) | Stage 0.2: audit findings, fixes, behavior changes, unresolved issues, next milestone |
| [docs/SECURITY_MODEL.md](docs/SECURITY_MODEL.md) | Permissions, plugin trust policy, filesystem rules, resource limits |
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | Modules, execution flow, agent contract, JSON shapes, exit codes |
| [docs/TEST_RESULTS.md](docs/TEST_RESULTS.md) | Exact test counts and runs per Python version |

## Install

Requires CPython 3.9 or newer. Tested on 3.9, 3.10, 3.11, 3.12 and 3.13 on
Linux. No runtime dependencies.

```bash
pip install -e .
```

Or run without installing:

```bash
PYTHONPATH=src python -m xxagi agents
```

## Usage

```bash
xx agents                                         # agents and their options
xx plugins                                        # discovered plugins and trust status
xx run researcher latency timeout --root ./logs   # lines containing ALL terms
cat report.txt | xx run analyst                   # counts, top terms, number stats
xx pipe researcher,analyst latency --root ./logs  # chain: each output feeds the next
xx run researcher error -o limit=20 --json        # options and JSON output
xx run researcher todo -o symlinks=inside         # follow symlinks that stay inside --root
xx --debug run myplugin x                         # traceback if an agent crashes
```

Exit codes: `0` ok, `1` no result, `2` usage or configuration error, `3`
agent failure or OS error, `130` interrupted, `141` output pipe closed.

### Option rules

Every `-o KEY=VALUE` is validated before any agent runs. A key no agent in
the chain declares, a malformed value, a value out of range, or a repeated
key is rejected with exit code `2`.

| Agent | Option | Accepts | Default | Notes |
|---|---|---|---|---|
| researcher | `limit` | integer 1–10000 | 50 | `0` and negatives are rejected; `truncated: true` means the limit was reached |
| researcher | `symlinks` | `skip` or `inside` | `skip` | `inside` follows links whose target is inside `--root` |
| analyst | `top` | integer 0–1000 | 10 | `0` turns off the top-terms list |

### Size limit for structured data and JSON output

`Result.data`, `Result.warnings` and every `--json` document are limited to
**16 MiB (16,777,216 bytes)**. Every string, dict key and whole value is
measured in UTF-8 bytes, and the final document is measured as it's written.
Oversized agent data is a contract failure (exit 3). An oversized `--json`
document is refused with a `serialization` error (exit 3), and nothing but
that error document is written. Text mode doesn't produce a JSON document,
so it's unaffected. Non-ASCII text can hit the limit sooner: JSON output is
ASCII, so `é` takes 6 bytes. For example, `--json` with `-o limit=10000`
over lines of CJK text is refused, but the same search in text mode works.
Details: [docs/SECURITY_MODEL.md](docs/SECURITY_MODEL.md) §5.

Integers must be plain decimal (`5`, `+5`, `05`). `1.5`, `1e3`, `0x10`, values
with spaces, and non-ASCII digits are rejected.

## Plugins

Plugins are packages exposing an `Agent` subclass in the `xxagi.agents`
entry-point group. **A plugin runs with your full user permissions. There is
no sandbox.** Plugins are discovered without being imported, and none is
loaded unless you list it explicitly:

```bash
export XXAGI_TRUSTED_PLUGINS=summarizer,translator
```

```toml
# the plugin's pyproject.toml
[project.entry-points."xxagi.agents"]
summarizer = "mypkg.summarizer:Summarizer"
```

```python
from xxagi.agent import Agent, AgentError, Context, Result
from xxagi.options import IntOption

class Summarizer(Agent):
    name = "summarizer"                  # must equal the entry-point name
    description = "First N characters."
    options = {"chars": IntOption(200, 1, 10_000, "characters to keep")}

    def run(self, task: str, ctx: Context) -> Result:
        if not task.strip():
            raise AgentError("summarizer needs input")   # exit 2
        return Result(output=task[: self.option(ctx, "chars")])
```

Plugins can't replace built-in agents. Duplicate names are refused, and a
failing plugin never takes the built-ins down. `Result.data` must be strict
JSON built from plain `dict`, `list`, `tuple`, `str`, `int`, `float`, `bool`
and `None`. Anything else is rejected as a contract failure, never converted. See
[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for the full result contract.

## Tests

```bash
python -m unittest discover -s tests          # 238 tests
scripts/release_check.sh python3.9 python3.13 # compile, 3 consecutive runs, CLI smoke tests
```

One test (real `chmod 000`) is skipped when run as root, because root
ignores file permissions. Run as a normal user to include it.
