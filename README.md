# xx-agi
Specialized multi-agent architecture and implementation for advanced AI systems (XX-AGI). Includes Operator CLI, Researcher, Analyst, and related components.

**Status: Stage 0.3.2 (plugin isolation, security remediation). Experimental, not production-ready.**
Plugins run in a separate worker process. Their file, network and process
access is kernel-restricted **only on Linux x86_64 with Landlock (kernel ≥ 6.7)
and seccomp**. Read
[docs/SECURITY_MODEL.md](docs/SECURITY_MODEL.md) before approving any plugin.

| Document | Contents |
|---|---|
| [docs/ORCHESTRATION.md](docs/ORCHESTRATION.md) | Stage 0.4: `xx orchestrate` task plans, task states, retries, timeouts, acceptance checks, critic, run records |
| [docs/STAGE_0_4_INTEGRATION_REPORT.md](docs/STAGE_0_4_INTEGRATION_REPORT.md) | Stage 0.4 (first part): architecture inventory, orchestration engine |
| [docs/STAGE_0_4_SANDBOXED_TEST_RUNNER.md](docs/STAGE_0_4_SANDBOXED_TEST_RUNNER.md) | Stage 0.4: sandboxed test runner (requests, workspace copies, enforcement, hard vs sampled limits) |
| [docs/STAGE_0_4_CODER_AGENT.md](docs/STAGE_0_4_CODER_AGENT.md) | Stage 0.4: Coder agent and model providers (mock; real adapter unverified) |
| [docs/STAGE_0_4_END_TO_END_WORKFLOWS.md](docs/STAGE_0_4_END_TO_END_WORKFLOWS.md) | Stage 0.4: permissions, messages, workflows 1–7 |
| [docs/STAGE_0_4_COMPLETION_REPORT.md](docs/STAGE_0_4_COMPLETION_REPORT.md) | Stage 0.4: acceptance gate and results |
| [docs/STAGE_0_3_2_F5_ASSESSMENT.md](docs/STAGE_0_3_2_F5_ASSESSMENT.md) | F5 residual: measurements and options for the owner's decision |
| [docs/STAGE_0_3_2_F5_REMEDIATION_REPORT.md](docs/STAGE_0_3_2_F5_REMEDIATION_REPORT.md) | F5 remediation: reproduction, conservative accounting, denied holders, residual limits (coverage corrected by F-1) |
| [docs/SECURITY_F1_THREAD_AWARE_METER_REPORT.md](docs/SECURITY_F1_THREAD_AWARE_METER_REPORT.md) | F-1 remediation: threads that hid held deleted files from the write meter; per-thread accounting, evidence, limits |
| [docs/MASTER_PROGRAMME_PROGRESS.md](docs/MASTER_PROGRAMME_PROGRESS.md) | Programme progress record and handoff |
| [docs/STAGE_0_3_2_SECURITY_FINAL_REPORT.md](docs/STAGE_0_3_2_SECURITY_FINAL_REPORT.md) | Stage 0.3.2 closure: five findings of the audit of 85efcf7 (other-process limits and scheduling, unsampled writes after closed pipes, deleted mappings, deep trees); fixes, tests, evidence and what remains open |
| [docs/STAGE_0_3_2_SECURITY_REMEDIATION_REPORT.md](docs/STAGE_0_3_2_SECURITY_REMEDIATION_REPORT.md) | Stage 0.3.2: six self-review findings (listen, signals, namespaces, reply memory, total writes, import-path reads); fixes, tests, results and remaining limits |
| [docs/STAGE_0_3_2_ASSESSMENT.md](docs/STAGE_0_3_2_ASSESSMENT.md) | Stage 0.3.2 assessment: each finding reproduced on the 0.3.1 code, planned changes and compatibility risks |
| [docs/STAGE_0_3_1_REPORT.md](docs/STAGE_0_3_1_REPORT.md) | Stage 0.3.1: audit findings remediated (read allowlist, UDP/UNIX sockets, root, reply parsing); results and limits |
| [docs/STAGE_0_3_1_ASSESSMENT.md](docs/STAGE_0_3_1_ASSESSMENT.md) | Stage 0.3.1 assessment: each audit finding reproduced, options and choices |
| [docs/STAGE_0_3_REPORT.md](docs/STAGE_0_3_REPORT.md) | Stage 0.3: plugin trust, capabilities, worker isolation; results, limits, risks |
| [docs/STAGE_0_3_ASSESSMENT.md](docs/STAGE_0_3_ASSESSMENT.md) | Stage 0.3 pre-implementation assessment: baseline, probes, isolation options |
| [docs/PLUGINS.md](docs/PLUGINS.md) | Writing, installing, approving and configuring plugins; migration from 0.2.x |
| [docs/STAGE_0_2_2_1_REPORT.md](docs/STAGE_0_2_2_1_REPORT.md) | Stage 0.2.2.1: bounded serializer options, exact integer sizes |
| [docs/STAGE_0_2_2_REPORT.md](docs/STAGE_0_2_2_REPORT.md) | Stage 0.2.2: strict JSON resource bounds (16 MiB limit) |
| [docs/STAGE_0_2_1_REPORT.md](docs/STAGE_0_2_1_REPORT.md) | Stage 0.2.1: strict JSON contract fix |
| [docs/STAGE_0_2_REPORT.md](docs/STAGE_0_2_REPORT.md) | Stage 0.2: audit findings, fixes, behavior changes, unresolved issues, next milestone |
| [docs/SECURITY_MODEL.md](docs/SECURITY_MODEL.md) | What is enforced and how: trust model, isolation, integrity, limits, residual risks |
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
xx plugins inspect NAME                           # identity, fingerprint, capabilities (runs no plugin code)
xx plugins trust NAME --grant read_root           # approve, pinning the plugin's current files
xx run researcher latency timeout --root ./logs   # lines containing ALL terms
cat report.txt | xx run analyst                   # counts, top terms, number stats
xx pipe researcher,analyst latency --root ./logs  # chain: each output feeds the next
xx run researcher error -o limit=20 --json        # options and JSON output
xx run researcher todo -o symlinks=inside         # follow symlinks that stay inside --root
xx --debug run myplugin x                         # traceback if an agent crashes
xx orchestrate docs/examples/coder_workflow.json --root PROJECT   # researcher -> coder -> analyst
```

The `coder` agent needs a model provider (`XXAGI_MODEL_PROVIDER`). None is
configured by default, so it fails with `dependency_unavailable`; the real
adapter is unverified. It never writes to the project: it returns a patch
tested in the sandboxed test runner. See
[docs/STAGE_0_4_CODER_AGENT.md](docs/STAGE_0_4_CODER_AGENT.md).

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
entry-point group, with a static `xxagi_plugin.json` manifest that declares
the capabilities they need. Full guide: [docs/PLUGINS.md](docs/PLUGINS.md).

- **Nothing runs until you approve it.** Discovery, `xx plugins` and
  `xx plugins inspect` never import plugin code. `xx plugins trust NAME`
  pins the plugin's entry point, distribution and a SHA-256 fingerprint of
  its files. Any later change makes it `rejected` until approved again.
  `XXAGI_TRUSTED_PLUGINS` (0.2.x) no longer grants anything.
- **Capabilities are explicit:** `read_root`, `temp_storage`,
  `write_output`, `network` (TCP ports). You must grant exactly what the
  manifest declares. The default is none.
- **Each call runs in a worker process** with a minimal environment, time,
  memory and file limits, and a JSON protocol. Its output is re-validated
  by the CLI, and its prints never reach stdout. A crash, hang or garbage
  reply fails that agent (exit 3) and never the CLI or the built-ins. After
  3 consecutive failures, a plugin is quarantined until `xx plugins reset`.
- **On Linux x86_64 with Landlock** (kernel ≥ 6.7) **and seccomp**, the
  kernel restricts the worker:
  - files: only a minimal runtime allowlist plus the paths granted;
  - network: only TCP to the ports granted; UDP, UNIX and raw sockets are
    denied;
  - processes: no programs can run and no processes can be created;
    threads work;
  - privileges: the worker holds no capabilities, even under root.

  Elsewhere a plugin is refused, unless approved with `--best-effort`, in
  which case it runs with only the protections available there. On
  non-x86_64 Linux that means no socket filter; without Landlock, no file
  restriction. Windows isn't supported for plugins, and macOS is untested.

```toml
# the plugin's pyproject.toml
[project.entry-points."xxagi.agents"]
summarizer = "mypkg.summarizer:Summarizer"
```

```json
// mypkg/xxagi_plugin.json
{"manifest_version": 1, "plugin_api": 1, "plugins": {"summarizer": {"capabilities": []}}}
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

```bash
pip install ./mypkg
xx plugins inspect summarizer
xx plugins trust summarizer
xx run summarizer "some long text" -o chars=20
```

`Result.data` must be strict JSON built from plain `dict`, `list`, `tuple`,
`str`, `int`, `float`, `bool` and `None`. See
[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for the result contract and the
worker protocol.

## Tests

```bash
python -m unittest discover -s tests          # 462 tests
scripts/release_check.sh python3.9 python3.13 # compile, 3 consecutive runs, CLI smoke tests
```

One test (real `chmod 000`) is skipped when run as root, because root
ignores file permissions. Run as a normal user to include it. The sandbox
enforcement tests are skipped, and reported as skipped, on systems without
Landlock ABI 4 or newer or without the x86_64 seccomp filter.
