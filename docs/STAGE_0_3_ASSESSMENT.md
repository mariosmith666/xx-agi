# Stage 0.3 Pre-Implementation Assessment

Written before any Stage 0.3 code change, against the Stage 0.2.2.1
baseline (commit `129a7b0`). Every claim below was checked in the source or
reproduced. The previous reports were not taken as evidence.

## 1. Baseline

| Interpreter | `python -m unittest discover -s tests` |
|---|---|
| CPython 3.9.25 (uv build) | Ran 238 tests, OK (skipped=1) |
| CPython 3.10.20 (uv build) | Ran 238 tests, OK (skipped=1) |
| CPython 3.11.18 | Ran 238 tests, OK (skipped=1) |
| CPython 3.12.3 | Ran 238 tests, OK (skipped=1) |
| CPython 3.13.18 | Ran 238 tests, OK (skipped=1) |

Linux 6.18 x86_64, run as root. The skip is the root-only `chmod 000` test.
The kernel offers Landlock ABI 7 (checked with the
`landlock_create_ruleset` version query). No other platforms were available.

## 2. Plugin code path (as implemented in 0.2.2.1)

1. **Discovery** (`registry._entry_points`): entry points in group
   `xxagi.agents` are read from installed-package metadata. No code runs.
2. **Trust** (`registry.load_registry`): a plugin is imported if its
   entry-point **name** is listed in `XXAGI_TRUSTED_PLUGINS`. Rejected
   before import: invalid names, names of built-ins, and names provided by
   more than one entry point.
3. **Registration = import** (`registry._load_one`): `ep.load()` imports
   the module *in the CLI process*, then `validate_agent_class` checks the
   class. This happens on **every** invocation, for every trusted plugin,
   including `xx run analyst` and `xx agents`.
4. **Execution** (`cli._run_pipeline`): `agent.run(task, ctx)` is called
   in-process. Exceptions, including `SystemExit`, are caught; the result is
   checked by `validate_result`.
5. **Errors**: contained as `AgentFailure` (exit 3) or `AgentError`
   (exit 2), with clipped and escaped messages.

There is one trust check (name in an environment variable). Registration
and execution aren't separated: being trusted means being imported, and
being imported means being runnable.

## 3. What a trusted plugin receives (reproduced with a probe plugin)

| Capability | 0.2.2.1 | Evidence |
|---|---|---|
| Runs its code on every CLI call | yes | import-time marker written by `xx run analyst` |
| Reads any file the user can read | yes | read a file outside `--root` |
| Writes any file the user can write | yes | created a file outside `--root` |
| Sees all environment variables (secrets) | yes | `len(os.environ)` = 200 |
| Network, subprocesses, threads | yes | ordinary Python |
| Sees earlier pipeline results (`ctx.history`) | yes | read the Analyst step's output |
| Writes to the CLI's stdout | yes | `print()` made `--json` output unparseable |
| Disables XX-AGI's checks | yes | replaced `cli.validate_result`; a non-JSON object was accepted (exit 0) |
| Ends the CLI process | yes | `os._exit(0)` in `run()`: exit 0, empty `--json` output (looks like success) |
| Hangs forever | yes | no timeout exists; killed externally after 5 s |
| Signals or ptraces the parent | yes | `os.kill(os.getppid(), 0)` succeeded |
| Unbounded memory or CPU | yes | no limit exists |

So the 0.2.2.1 documentation is accurate that plugins are not isolated.
But in-process execution also lets a plugin defeat the output contract that
0.2.1 and 0.2.2 hardened. Everything validated in-process is only as strong
as the least trustworthy plugin.

## 4. Identity and integrity

- Trust is keyed by entry-point name only. Replacing the installed package
  (same name, different code) keeps it trusted.
- No record of which distribution, which entry-point target, or which files
  were approved. Python 3.9 doesn't expose `EntryPoint.dist`.
- No manifest or API version. Capabilities are not declared.
- Changed plugin files are undetectable.

## 5. Failure handling

- No timeout, memory or CPU limits.
- No memory of failures: a plugin that crashes every time runs every time.
- A failing trusted plugin warns on every invocation, even when unused.
- Plugin `stdout` and diagnostics share the CLI's streams.

## 6. Isolation options considered

| Option | Containment | Portability | Verdict |
|---|---|---|---|
| In-process (status quo) | none: a plugin can patch XX-AGI itself | all | rejected |
| In-process "restricted Python" | none reliable; known escapes | all | rejected: not a security boundary |
| Subprocess worker, JSON over pipes | crash, timeout, memory (rlimits), stdout separation; XX-AGI's own checks run in a process the plugin can't touch | POSIX | **selected** as the baseline for every third-party plugin |
| + Landlock (Linux ≥ 5.13; TCP ≥ 6.7; signal scoping ≥ 6.12) | kernel-enforced filesystem read/write/execute rules, TCP connect/bind rules, no signals to or ptrace of processes outside the sandbox; unprivileged, via stdlib `ctypes` | Linux only; strength depends on kernel ABI | **selected**, applied inside the worker before plugin code is imported |
| seccomp-bpf | syscall filtering | Linux; needs a BPF program assembled by hand without dependencies | deferred: high maintenance cost, easy to get wrong |
| Namespaces / containers / bubblewrap | strongest | needs privileges, user namespaces, or an external binary | deferred: documented extension point |

Trade-off chosen: worker subprocess + rlimits everywhere, plus Landlock
where the kernel supports it. Required by default, with an explicit,
recorded per-plugin opt-out. A Python-level permission check alone would
have been a convention, not an enforcement mechanism.

## 7. Trust storage options considered

| Option | Verdict |
|---|---|
| Keep `XXAGI_TRUSTED_PLUGINS` (names only) | rejected as a trust source: no identity pinning; can't express permissions; environment is easy to inherit by accident |
| Signed plugins (public-key signatures) | rejected for now: needs key distribution, revocation and rotation that this project can't maintain; a signature without a trust anchor proves nothing |
| Per-user trust file with pinned identity and a content hash of the approved files, written by an explicit `xx plugins trust` command | **selected**. The hash proves *these are the files you approved*, not *who wrote them* |

## 8. Plan

1. Trust file and plugin state (`plugin_config.py`), static manifests and
   fingerprints (`integrity.py`). No plugin code runs to compute either.
2. Capabilities (`capabilities.py`): declared by the plugin's manifest,
   granted only by the trust record, and both must match exactly.
3. Worker (`worker.py`, `sandbox.py`) and the parent side
   (`isolation.py`): strict JSON protocol, size limits, timeouts, crash and
   malformed-response handling, cleanup.
4. Registry: separate registration (static checks, then a sandboxed
   `describe`) and execution (re-verification, then a sandboxed `run`)
   checks; lazy loading; failure quarantine.
5. CLI: `xx plugins inspect|trust|disable|revoke|reset`.
6. Adversarial test suite, documentation, release.
