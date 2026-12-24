# Stage 0.4: sandboxed test runner

Package: `src/xxagi/testrunner/`. It runs a project's tests in the
existing worker sandbox, on a disposable copy of the project. The original
project is only ever read.

## Components

| Module | Responsibility |
|---|---|
| `request.py` | Structured request (`TestRequest`), operator policy (`TestPolicy`), validation. Nothing runs before validation succeeds |
| `workspace.py` | Disposable copy (`copy_workspace`), manifests and hashes (`scan`), change lists (`changes`), reviewable diffs (`unified_diff`) |
| `worker.py` | The sandboxed worker: sandbox initialization, then the framework, run in-process |
| `runner.py` | Supervision through `isolation.exchange`, result collection and re-validation, cleanup, error reporting (`run_tests`), and the agent-facing interface (`TestRunnerClient`) |
| `isolation.py` (shared) | Process supervision, wall-clock deadline, response and diagnostics caps, write-limit sampling, process-group kill, tree removal. Stage 0.4 added `worker="testrun"` and cancellation |

The test-runner worker is a second entry in `isolation.WORKER_MODULES`. It
is started exactly like the plugin worker, with no new or weaker boundary:
- interpreter flags `python -I -S -B`;
- an empty environment (`PATH`, `LC_ALL`, `HOME` and `TMPDIR` only);
- its own session;
- pipes only.

## Request

| Field | Validation |
|---|---|
| `execution_id` | 32 lowercase hex digits. Generated if absent; unique per client |
| `project_id` | Short name; used for records only |
| `workspace` | An existing directory whose real path, symlinks resolved, lies inside a root in `TestPolicy.allowed_roots`. `/` is never accepted |
| `framework` | `unittest` or `compileall`; nothing else |
| `start_dir` | Relative, normalized, no `..`, a directory inside the workspace |
| `pattern` | Simple file glob (`[A-Za-z0-9_*?.\-\[\]]`) |
| `tests` | At most 200 dotted Python names |
| `timeout` | 1–600 s (default 60) |
| `memory_mb` | 128–4096 (default 512) |
| `max_output_bytes` | 1 KiB – 1 MiB (default 64 KiB) |
| `permissions` | A subset of `read_workspace` and `write_workspace_copy`. Anything else is refused |

**Unknown fields are refused,** for example `command`, `env` or `network`.

**Fixed by design, not configurable:**
- **Command line:** there is no field for one. The worker runs a fixed
  framework in-process.
- **Environment:** empty.
- **Working directory:** the copy.

## Workspace isolation

`copy_workspace` copies file by file with `O_NOFOLLOW`. Everything goes
into a private (0700) directory created for the run (`xxagi-testrun-*`).

**Never copied** (each exclusion is reported):
- symlinks and special files;
- version-control and cache directories (`.git`, `__pycache__`,
  `.venv`, …);
- bytecode;
- files whose names commonly hold credentials (`.env*`, `*.pem`,
  `*.key`, `id_rsa*`, `.netrc`, `.pypirc`, `credentials*`, …).

**Limits:** 5,000 files, 100 MiB in total, 8 MiB per file.

**Cleanup:** the run directory is removed afterwards with the fd-based
`_remove_tree`. The report says `removed`, or `left: PATH` if removal
failed.

## Sandbox (what the worker enforces)

Applied in this order, as for plugins:

1. **rlimits:** CPU (timeout + 1 s), address space (`memory_mb`), 64
   open files, no core dumps, 64 MiB per file.
2. **Capability drop.**
3. **No new privileges.**
4. **Landlock.**
   - Read: the interpreter's runtime paths, the `xxagi` package, and the
     copy.
   - Write: the copy only.
   - No TCP.
5. **seccomp.**
   - No sockets except `AF_UNIX`.
   - No process creation (`fork`, `vfork`, non-thread `clone`).
   - No signals to, or changes of, other processes.
   - No namespaces.
   - No SysV IPC or keyrings.

**Fail closed:** with `required` set (always, in Stage 0.4), a missing
layer ends the run with `sandbox_error`, before any test code runs. This
is tested with Landlock reported missing (`FailClosedTest`).

**Child processes:** code under test cannot start any. `subprocess` and
`os.fork` fail with `EACCES`. This is tested live.

## Resource controls: hard versus sampled

| Resource | Control | Kind |
|---|---|---|
| Wall time | Parent deadline (`timeout` + 5 s), process-group kill | Hard |
| CPU | `RLIMIT_CPU` | Hard |
| Memory | `RLIMIT_AS` | Hard |
| Processes | seccomp denies creation | Hard |
| File descriptors | `RLIMIT_NOFILE` 64 | Hard |
| File size | `RLIMIT_FSIZE` 64 MiB per file | Hard |
| Output | Diagnostics capped by `isolation`; report clipped to `max_output_bytes`, with `output_truncated` | Hard |
| Response size | Capped and re-validated by the parent | Hard |
| Total disk written in the copy | `_WriteMeter`: 256 MiB / 10,000 entries | **Sampled, not a quota** |

**Overshoot of the sampled write limit:**
- **Named files:** a fast writer overshoots by what it writes between
  samples (§6.3 of the 0.3.2 report).
- **Deleted files** (F5 remediation): counted while the worker maps them,
  shared or private. Where they can't be measured they are charged their
  maximum size, 65 MiB each. Holders the meter can't see (descriptors in
  flight, Landlock domains) and `fallocate` past the file size are denied
  by seccomp. This applies to the runner and plugins alike: both use
  `isolation._WriteMeter` and `sandbox._seccomp_program`.
- **Threads** (F-1 remediation): every thread's descriptor table and the
  shared memory map are measured, also after the main thread exits.
  Before that fix, a thread could hold deleted files out of sight once the
  main thread had exited. See
  [SECURITY_F1_THREAD_AWARE_METER_REPORT.md](SECURITY_F1_THREAD_AWARE_METER_REPORT.md).
- **Conservative cost:** as non-root, code under test that keeps four or
  more deleted files mapped is stopped with `resource_limit`, even when
  they are small.
- **Details:**
  [STAGE_0_3_2_F5_REMEDIATION_REPORT.md](STAGE_0_3_2_F5_REMEDIATION_REPORT.md).

## Output and results

The report (`TestReport.to_json()`) contains:
- `execution_id`, `status`, `message`, `framework`;
- `tests_run`;
- `failures` and `errors`: at most 50 each, with test id and clipped
  detail;
- `failures_total`, `errors_total`, `skipped`, `duration`;
- `output`, `output_truncated`;
- `excluded`, `enforcement`, `cleanup`.

**Statuses:**
- `passed`, `failed`, `no_tests`;
- `timeout`, `cancelled`, `resource_limit`;
- `sandbox_error`, `error`, `rejected`.

`passed` requires all of: at least one test ran, no failures or errors,
and the framework reported success.

**Exit code:** there is no separate field. A crash of the worker is
reported in `message` with its signal (for example `SIGABRT`).

**Output is untrusted data.** It is never interpreted, and the report says
so. Code under test runs in the worker and could forge its own counts: a
`passed` status means "the code in the copy reported passing", inside the
sandbox.

## Interface for agents

```python
client = TestRunnerClient(TestPolicy(allowed_roots=(workspace_parent,)))
eid = client.submit({"workspace": ws, "start_dir": "tests", "timeout": 60})
client.status(eid)          # running | cancelling | <final status> | unknown
report = client.result(eid) # waits; TestReport
client.cancel(eid)          # kills the worker; status "cancelled"
```

At most 2 runs execute at a time. Execution ids are single use. An
invalid request still gets an id, and a `rejected` report.

## Frameworks: supported and not

| Tool | Status |
|---|---|
| `unittest` (discovery or named tests) | Supported |
| `compileall`-style syntax check (`framework: compileall`) | Supported; nothing is imported |
| pytest | **Not supported.** Not in the standard library, and installed only for the 3.13 interpreter here. Running it would need its site-packages readable and its plugin loading reviewed. Reported as a limitation |
| mypy / other type checkers | **Not supported**, for the same reasons |
| Arbitrary commands | Never: the request has no field for them |

## Tests

`tests/test_testrunner.py` has 23 tests, all in the security gate.
- **Validation:** 17 rejected request shapes, symlinked workspaces, and
  rejected requests that start nothing.
- **Workspace:** exclusions and the diff.
- **Real-kernel runs:**
  - pass, fail, import error, no tests, compileall;
  - timeout, output bound, memory limit;
  - hostile tests: reading outside, `/etc/shadow`, writing outside,
    modifying the original, spawn, fork, network, signalling the parent;
  - the client (submit, id, status, result) and cancellation;
  - a missing workspace, a worker that fails to start, a crash, and a
    cleanup failure.
- **Fail closed:** Landlock reported missing, so nothing runs.

## Acceptance criteria (mission §3.10)

| # | Criterion | Evidence |
|---|---|---|
| 1 | Authorized workspace access | `test_passing`; `RequestValidationTest` |
| 2 | Successful execution of a controlled suite | `test_passing` |
| 3 | Rejection of invalid requests | `test_rejections`, `test_rejected_request_starts_nothing` |
| 4 | Rejection of unauthorized workspace access | `test_rejections` (outside roots, `/`), `test_symlinked_workspace_resolved_against_roots`, hostile `test_read_outside` |
| 5 | Timeout enforcement | `test_timeout_kills` |
| 6 | Output-size enforcement | `test_output_is_bounded` |
| 7 | Resource limits | `test_memory_limit`; file descriptors and processes by rlimit and seccomp (spawn and fork tests) |
| 8 | Cancellation | `test_client_cancel` |
| 9 | Cleanup after success | Every `run_ok` asserts `cleanup == "removed"` |
| 10 | Cleanup after failure | Same check in the failing, timeout, crash and cancel tests; `test_cleanup_failure_is_reported` |
| 11 | Original project preserved | Every `run_ok` compares a tree hash before and after |
| 12 | Sandbox restrictions preserved | `test_hostile_tests_are_contained`; the enforcement report; `FailClosedTest`; the unchanged 0.3.2 gate tests |

All of these were run live on the real kernel, as root and as `nobody`.
