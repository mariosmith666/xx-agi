# Stage 0.4 Integration Report

> **Superseded status (completion work).** This report records the first
> part of Stage 0.4 (commit `b345528`) and is kept as written. The Coder,
> the sandboxed test runner and workflows 1–7 were added afterwards. The
> current status is in
> [STAGE_0_4_COMPLETION_REPORT.md](STAGE_0_4_COMPLETION_REPORT.md).

- **Branch:** `stage-0.4-integration`, based on
  `stage-0.3.2-security-verification`.
- **Status: PARTIALLY IMPLEMENTED, TESTED.** The orchestration core,
  agent contracts, verification and critic are implemented and tested.
- **Stage 0.4 is not COMPLETE:** there is no Coder agent, so the coding
  workflows (3 and 5) aren't demonstrated (§4).
- All results are the author's own (Claude); nothing here is
  independently verified.

## 1. Architecture inventory (before this stage)

| Module | Purpose | Status / tests |
|---|---|---|
| `cli` | `xx agents`, `plugins`, `run`, `pipe`; exit codes; JSON output | Working; `test_cli`, `test_pipeline`, `test_subprocess` |
| `agent` | `Agent`, `Result`, `Context`, `AgentError`/`AgentFailure`, `validate_result` | Working; used by every agent |
| `options` | Declared options, strict `-o` parsing | Working |
| `registry` | Built-ins plus trusted plugins; describe/run through the worker; quarantine | Working; `test_plugins`, `test_plugin_security` |
| `plugin_config`, `plugin_admin`, `integrity`, `capabilities` | Trust file, approvals, file pinning, capability names | Working |
| `isolation`, `worker`, `sandbox` | Worker process, protocol, Landlock, seccomp, rlimits, write meter | Working; security gate (145 tests) |
| `strictjson`, `sanitize`, `fs` | Strict JSON, terminal-safe text, safe file reading | Working |
| `agents.researcher` | Keyword search over local files under `--root` | Working; local retrieval only |
| `agents.analyst` | Counts, top terms, numeric statistics | Working; descriptive only |

Findings from the inventory:
- **Missing,** although the programme says earlier stages produced
  them: a Coder, a Critic, request understanding, task decomposition,
  answer verification, and an orchestration engine.
- **Only orchestration:** `pipe`, a linear chain with no task state,
  retries, timeouts for built-ins, verification or records.
- **No problems found:** no circular imports and no duplicate
  implementations, and error handling was already consistent (exit codes
  0/1/2/3).

## 2. What was built

| Component | Where | Status |
|---|---|---|
| Plan format and validation: strict JSON, DAG, cycle/unknown/self-dependency checks, limits | `orchestration/plan.py` | IMPLEMENTED, TESTED |
| Task state machine, 10 states, transition table; error categories; retry policy | `orchestration/states.py` | IMPLEMENTED, TESTED |
| Engine: registry validation, topological sequencing, dependency propagation, per-attempt timeout, bounded retries, cancellation, events, run record | `orchestration/engine.py` | IMPLEMENTED, TESTED |
| Deterministic acceptance checks | `orchestration/verify.py` | IMPLEMENTED, TESTED |
| Advisory critic (structured findings) | `orchestration/critic.py` | IMPLEMENTED, TESTED |
| Agent contracts (`xx agents --json`): identity, role, input/output schema, declared output keys, options, permissions, isolation, limits, error behaviour | `orchestration/contracts.py`; `role`, `permissions`, `output_keys` on the built-ins | IMPLEMENTED, TESTED |
| CLI `xx orchestrate PLAN [--json] [--record FILE]` | `cli.py` | IMPLEMENTED, TESTED |
| Coder agent | — | **NOT IMPLEMENTED** (§4) |
| Researcher with external search | — | **NOT IMPLEMENTED**; local search only, and labelled as such |

Design decisions:
- **Sequential execution.** Agents share the registry and the plugin
  state file, and neither is thread-safe. Parallelism needs per-task
  isolation first.
- **Timeouts.** A built-in attempt runs in a helper thread and is
  abandoned on timeout, because Python can't safely kill a thread. The
  critic flags it. Plugins stay bounded and killed by their worker.
- **Plugins run only through `Registry.execute`.** The trust re-check,
  sandbox, limits and quarantine all still apply. The engine can't widen
  a plugin's permissions: it passes only the task text and declared
  options.
- **Options** are validated by the same `options.resolve` as `-o`.
- **Contract metadata** comes from class attributes and trust records,
  never from what the agent reports at run time.

## 3. Integration workflows (programme §5.8)

All of them are in `tests/test_orchestration.py` and run on every suite
run.

| # | Workflow | Test | Agents and sequence | Outcome checked |
|---|---|---|---|---|
| 1 | Research | `test_w1_research` | researcher | COMPLETED; hits keep their source path; checks passed |
| 2 | Analysis | `test_w2_analysis` | analyst | COMPLETED; mean = 5 |
| 3 | Coding | — | — | **Not demonstrated: no Coder agent** |
| 4 | Research + analysis | `test_w4_research_then_analysis`, CLI tests, example plan | researcher → analyst | Order of RUNNING events; the analyst reads the researcher's output (max = 18) |
| 5 | Coding + testing | — | — | **Not demonstrated** |
| 6 | Failed-agent recovery | `test_w6_*` (4 tests) | flaky test agent, contract/crash agents | Recovers on the 3rd attempt; retries bounded at 4 calls; dependants fail with `dependency_unavailable` while an independent task completes; contract violations not retried |
| 7 | Cancellation | `test_w7_*` (2) | echo | Cancelled after task 1: the rest are CANCELLED and never attempted |
| 8 | Timeout | `test_w8_timeout` | sleeper | Two timed-out attempts (0.3 s each), `timeout` category, critic `abandoned_attempt`; finishes in < 5 s |
| 9 | Invalid input | `test_w9_*` (2), CLI tests | badinput, unknown agent/option | `invalid_input`, not retried; the plan is rejected before any attempt (exit 2) |
| 10 | Verification failure | `test_w10_verification_failure` | researcher → analyst | `verification_failure`; the result is kept as evidence; the dependant is blocked |

Every workflow test replays the event log against the transition table,
and checks that:
- every task and the run end in a final state;
- the timestamps are monotonic;
- the record serializes as strict JSON.

**Security in integration.** `SandboxedPluginWorkflowTest` runs the
adversarial probe plugin through the engine. Its attempts to read a
secret outside its grants, and to spawn a process, fail with
`Permission denied` from the sandbox. The secret never appears in the
record.

**Reproducible demonstration.**
```
PYTHONPATH=src python3 -m xxagi orchestrate docs/examples/research_analysis.json --root docs
```
On this branch the run gives:
- `find` COMPLETED, with 8 hits and its checks passed;
- `summarize` COMPLETED, with its checks passed;
- 14 events and no critic findings.

The analyst's numbers here are line numbers and figures taken from the
matched text. The demonstration shows the data flow, not a meaningful
statistical conclusion.

## 4. Not done, and why

- **Coder (workflows 3 and 5): NOT IMPLEMENTED.** A Coder must
  1. produce changes from a task, which needs a model (no provider or
     credentials yet; Stage 0.7), and
  2. run the project's tests, which means executing untrusted project
     code.

  The plugin worker runs only pinned, approved entry points, and there
  is no sandboxed execution path for arbitrary project code. Building a
  Coder that applies changes and runs tests without one would breach
  programme rule 2.5. Planned: a sandboxed test-runner worker (temporary
  copy of the workspace, Landlock read-only on the source, write only to
  the copy, no network), then a Coder that applies structured edits
  there and reports the diff and test results.
- **External research: NOT IMPLEMENTED.** No search provider is
  authorised. The Researcher is local only, and its contract says so.
- **Parallel execution, persistent task store, resumable runs:** not
  implemented (records are written once, at the end).

## 5. Test results

| Run | Result |
|---|---|
| Full suite, root, CPython 3.13.18 | 413 tests, OK, 1 skipped (`test_real_chmod_000`, root bypasses permissions) |
| `tests/test_orchestration.py` | 29 tests, OK (the sandboxed-plugin test ran, not skipped) |

| Security gate, root | 145/145, 0 skipped (unchanged) |
| `scripts/release_check.sh python3.9 … python3.13` | overall PASS: 413 tests × 3 runs per interpreter (CPython 3.9.25, 3.10.20, 3.11.18, 3.12.3, 3.13.18), 1 root-only skip each; every security module OK; 140 smoke checks ok |

## 6. Acceptance criteria (programme §5.9)

| Criterion | Status |
|---|---|
| The main orchestration path works | Yes (tested) |
| Core agent interfaces documented | Yes: ORCHESTRATION.md, `xx agents --json` |
| Required agents integrate successfully | **No**: Researcher and Analyst do, but there is no Coder; the Critic is a run reviewer, not an agent |
| Task state consistent | Yes (replayed in every workflow test) |
| Errors propagate predictably | Yes (categories, dependency propagation) |
| Security restrictions still enforced | Yes (sandboxed plugin test; the security gate is unchanged) |
| Integration tests pass | Yes, for workflows 1, 2, 4, 6–10 |
| End-to-end demonstration reproducible | Yes (example plan) |

**Stage 0.4 status:** PARTIALLY IMPLEMENTED. It is not complete until the
Coder workflows exist.
