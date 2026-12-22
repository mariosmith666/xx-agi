# Orchestration (Stage 0.4)

`xx orchestrate PLAN` runs a JSON task plan: a dependency graph of agent
calls, with per-task timeouts, bounded retries, deterministic acceptance
checks, an advisory critic, and a complete run record.

```
xx orchestrate docs/examples/research_analysis.json --root docs
xx orchestrate plan.json --json                  # full run record on stdout
xx orchestrate plan.json --record run.json       # also write it (new file, 0600)
xx orchestrate plan.json --grant read_root       # grant only these permissions (or 'none')
xx agents --json                                 # every agent's contract
```

**Exit codes:**
- 0: every task completed;
- 2: invalid plan, unknown agent or option (nothing ran);
- 3: a task failed;
- 130: interrupted.

## Plan format

```json
{"version": 1,
 "request": "original request text, kept verbatim in the record",
 "tasks": [
   {"id": "find", "agent": "researcher", "input": "latency",
    "options": {"limit": 20}, "timeout": 30, "retries": 1,
    "accept": {"ok": true, "data_min_items": {"hits": 1}}},
   {"id": "stats", "agent": "analyst", "input_from": ["find"]}
 ]}
```

| Key | Meaning |
|---|---|
| `id` | `[a-z][a-z0-9_-]{0,31}`, unique |
| `agent` | A registered agent: built-in, or a trusted plugin (runs in its sandbox) |
| `input` / `input_from` | Exactly one. `input` is literal task text. `input_from` takes the outputs of the named tasks, joined by newlines; each is also a dependency |
| `depends_on` | Ordering without passing output |
| `options` | The agent's declared options, validated as `-o` would be |
| `timeout` | Seconds per attempt, 0.1–3600 (default 60) |
| `retries` | 0–3 further attempts. Only after a timeout or an agent fault (exception, crash); never after invalid input, a permission refusal, or a contract or protocol violation |
| `accept` | Acceptance criteria: `ok`, `output_nonempty`, `output_contains`, `data_has`, `data_min_items`, `data_equals`, `no_warnings`; for agents that report changes and tests (the Coder): `files_exist`, `files_modified`, `only_files`, `tests_passed`, `original_unchanged` (see `orchestration/verify.py`) |

A plan is rejected before anything runs if it is not strict JSON, has an
unknown key, a duplicate or malformed id, an unknown, self or cyclic
dependency, more than 64 tasks, an unknown agent or option, or an
invalid criterion.

## Task states

```
run:   CREATED → VALIDATING → PLANNING → RUNNING → VERIFYING → COMPLETED
                      ↘ FAILED                        ↘ FAILED / CANCELLED
task:  CREATED → WAITING → READY → RUNNING → VERIFYING → COMPLETED
                    ↘        ↘        ↘  ↖ (retry)  ↘
                    FAILED / CANCELLED (from any non-final state)
```

The full table is `orchestration.states.TRANSITIONS`. Any other change
raises `InvalidTransition`. COMPLETED, FAILED and CANCELLED are final.
When a run ends, every task is in a final state, including after
cancellation or an internal error.

A task whose dependency did not complete fails with
`dependency_unavailable` and never runs. Independent tasks still run.

Every failure has one category:
- `invalid_input`
- `permission_denied`
- `resource_exhausted`
- `timeout`
- `dependency_unavailable`
- `agent_failure`
- `model_failure`
- `storage_failure`
- `verification_failure`
- `internal`

A result whose checks fail keeps the result in the record as evidence,
and the task FAILS with `verification_failure`. `Result.ok = false` is a
failure unless the plan accepts it (`"accept": {"ok": false}`).

## Run record

`--json` and `--record` write strict JSON with these fields:
- `run_id`, `state`, `error`;
- `started_unix`, `duration`;
- `request`, `plan`, `order`;
- per task:
  - `state`;
  - `attempts`: number, start, duration, outcome, message;
  - `result`: output clipped at 100,000 characters, plus its full length;
  - `verification`: each check, and whether all passed;
  - `error`;
- `events`: each state change, with its sequence number and monotonic time;
- `grants`: the permissions this run granted;
- `messages`: every hand-over (task input, result, failure) with run, task,
  sender and recipient ids set by the engine;
- `critic`.

## Permissions and messages (Stage 0.4)

Before a task runs, its agent's declared permissions must lie within its
role's ceiling and the run's grants (`--grant`). Otherwise it fails with
`permission_denied` and does not run. A built-in without `read_root` gets
no root in its context. Identity fields of messages come from the engine
only; agent output is always just a message body. Details and the
per-component table:
[STAGE_0_4_END_TO_END_WORKFLOWS.md](STAGE_0_4_END_TO_END_WORKFLOWS.md).

The record is the observability layer for Stage 0.4. It holds no
secrets: plugin environment and diagnostics are not included.

## What the checks and the critic are not

Acceptance checks test the result against criteria written in the plan.
They don't judge whether an answer is true.

The critic is deterministic and advisory. It reports:
- failed or cancelled tasks;
- tasks completed without acceptance criteria ("unverified");
- agent warnings;
- retries;
- abandoned timed-out attempts;
- an empty final output.

It runs in the same system it reviews. It is not independent
verification, and a run with no findings is not thereby correct.

## Limits

- **Tasks run one at a time,** in a topological order (file order among
  ready tasks). There is no parallel execution.
- **A built-in agent can't be pre-empted.** On timeout the engine stops
  waiting and discards the result, but the attempt's thread finishes in
  the background. Plugins are also killed by their own worker timeout.
- **Model use is limited to the Coder,** and only with a configured
  provider (none by default; the real adapter is unverified).
  `researcher` searches local files only (no internet). `analyst`
  computes descriptive statistics. See
  [STAGE_0_4_CODER_AGENT.md](STAGE_0_4_CODER_AGENT.md).
