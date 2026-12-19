# Test Results (Stage 0.3)

Recorded on Linux 6.18.44-fc-v3140 (x86_64), 2026-12-19,
Landlock ABI 7. Logs below are copied verbatim from the runs. Nothing was
edited or re-typed. All runs are of commit `d4d61df` (the last code or test
change); later commits change documentation only.

## Test inventory: 299 tests

| Module | Tests | Change in 0.3 |
|---|---|---|
| `tests/test_analyst.py` | 21 | |
| `tests/test_cli.py` | 11 | |
| `tests/test_fs_security.py` | 26 | |
| `tests/test_pipeline.py` | 22 | 1 assertion updated (plugin history) |
| `tests/test_plugin_security.py` | 60 | **new** |
| `tests/test_plugins.py` | 36 | assertions updated for the trust file and worker (see report §6) |
| `tests/test_researcher.py` | 26 | |
| `tests/test_strict_json.py` | 28 | 1 test updated (cross-process mutation) |
| `tests/test_strict_json_limits.py` | 42 | trust helper only |
| `tests/test_strict_json_options.py` | 17 | |
| `tests/test_subprocess.py` | 10 | 1 updated, 1 new (legacy variable) |
| **Total** | **299** | |

No test was removed. No test is skipped to obtain a pass.

## Skips

- As **root**, 1 test is skipped: the real `chmod 000` test in
  `test_fs_security`, because root ignores file permissions.
- As **nobody** (uid 65534), nothing is skipped.
- On a kernel without Landlock ABI ≥ 4, the 12 `CapabilityEnforcementTest`
  tests would be skipped (`kernel lacks Landlock ABI >= 4`), and
  `test_cannot_signal_the_cli_process` needs ABI ≥ 6. On this machine
  (ABI 7) all of them ran. **Not tested:** a kernel without Landlock, or
  with ABI 4–5.

## Interpreters tested

CPython 3.9.25 and 3.10.20 (uv-managed builds), 3.11.18, 3.12.3 and 3.13.18
(system packages). **Not tested:** Windows, macOS, PyPy, CPython 3.14,
non-x86_64.

## 1. Release check: compile, three consecutive full runs, separate modules, CLI smoke tests

Command: `scripts/release_check.sh <python>`, once per interpreter (as root).

```
=== CPython 3.9.25 (/root/.local/share/uv/python/cpython-3.9-linux-x86_64-gnu/bin/python3.9)
compileall: ok
run 1: Ran 299 tests in 50.574s -> OK (skipped=1) (exit 0)
run 2: Ran 299 tests in 48.966s -> OK (skipped=1) (exit 0)
run 3: Ran 299 tests in 49.989s -> OK (skipped=1) (exit 0)
test_strict_json module: Ran 28 tests in 8.135s -> OK (exit 0)
test_strict_json_limits module: Ran 42 tests in 7.333s -> OK (exit 0)
test_strict_json_options module: Ran 17 tests in 0.005s -> OK (exit 0)
test_plugin_security module: Ran 60 tests in 25.347s -> OK (exit 0)
smoke ok:   version (exit 0)
smoke ok:   agents (exit 0)
smoke ok:   plugins (exit 0)
smoke ok:   run researcher --json (exit 0)
smoke ok:   researcher JSON valid
smoke ok:   pipe researcher,analyst --json (exit 0)
smoke ok:   pipe JSON valid
smoke ok:   analyst from stdin (exit 0)
smoke ok:   no result (exit 1)
smoke ok:   limit=0 rejected (exit 2)
smoke ok:   top=-1 rejected (exit 2)
smoke ok:   error JSON valid
smoke ok:   untrusted plugin refused (exit 2)
smoke ok:   legacy trust variable grants nothing (exit 2)
smoke ok:   plugins trust badjson (exit 0)
smoke ok:   plugins trust escape (exit 0)
smoke ok:   plugins inspect (exit 0)
smoke ok:   sandboxed plugin cannot read outside --root (exit 3)
smoke ok:   secret not leaked
smoke ok:   plugin non-JSON data rejected (exit 3)
smoke ok:   contract-failure JSON valid
smoke ok:   no traceback
smoke ok:   error classified agent_contract
smoke ok:   oversized --json refused (exit 3)
smoke ok:   size-refusal JSON valid
smoke ok:   size refusal classified, no partial output
smoke ok:   no traceback (size refusal)
smoke ok:   same search in text mode (exit 0)
=== overall: PASS
=== CPython 3.10.20 (/root/.local/share/uv/python/cpython-3.10-linux-x86_64-gnu/bin/python3.10)
compileall: ok
run 1: Ran 299 tests in 51.266s -> OK (skipped=1) (exit 0)
run 2: Ran 299 tests in 50.971s -> OK (skipped=1) (exit 0)
run 3: Ran 299 tests in 50.963s -> OK (skipped=1) (exit 0)
test_strict_json module: Ran 28 tests in 7.086s -> OK (exit 0)
test_strict_json_limits module: Ran 42 tests in 6.678s -> OK (exit 0)
test_strict_json_options module: Ran 17 tests in 0.006s -> OK (exit 0)
test_plugin_security module: Ran 60 tests in 22.951s -> OK (exit 0)
smoke ok:   version (exit 0)
smoke ok:   agents (exit 0)
smoke ok:   plugins (exit 0)
smoke ok:   run researcher --json (exit 0)
smoke ok:   researcher JSON valid
smoke ok:   pipe researcher,analyst --json (exit 0)
smoke ok:   pipe JSON valid
smoke ok:   analyst from stdin (exit 0)
smoke ok:   no result (exit 1)
smoke ok:   limit=0 rejected (exit 2)
smoke ok:   top=-1 rejected (exit 2)
smoke ok:   error JSON valid
smoke ok:   untrusted plugin refused (exit 2)
smoke ok:   legacy trust variable grants nothing (exit 2)
smoke ok:   plugins trust badjson (exit 0)
smoke ok:   plugins trust escape (exit 0)
smoke ok:   plugins inspect (exit 0)
smoke ok:   sandboxed plugin cannot read outside --root (exit 3)
smoke ok:   secret not leaked
smoke ok:   plugin non-JSON data rejected (exit 3)
smoke ok:   contract-failure JSON valid
smoke ok:   no traceback
smoke ok:   error classified agent_contract
smoke ok:   oversized --json refused (exit 3)
smoke ok:   size-refusal JSON valid
smoke ok:   size refusal classified, no partial output
smoke ok:   no traceback (size refusal)
smoke ok:   same search in text mode (exit 0)
=== overall: PASS
=== CPython 3.11.18 (python3.11)
compileall: ok
run 1: Ran 299 tests in 56.275s -> OK (skipped=1) (exit 0)
run 2: Ran 299 tests in 55.985s -> OK (skipped=1) (exit 0)
run 3: Ran 299 tests in 62.849s -> OK (skipped=1) (exit 0)
test_strict_json module: Ran 28 tests in 7.018s -> OK (exit 0)
test_strict_json_limits module: Ran 42 tests in 14.244s -> OK (exit 0)
test_strict_json_options module: Ran 17 tests in 0.004s -> OK (exit 0)
test_plugin_security module: Ran 60 tests in 22.620s -> OK (exit 0)
smoke ok:   version (exit 0)
smoke ok:   agents (exit 0)
smoke ok:   plugins (exit 0)
smoke ok:   run researcher --json (exit 0)
smoke ok:   researcher JSON valid
smoke ok:   pipe researcher,analyst --json (exit 0)
smoke ok:   pipe JSON valid
smoke ok:   analyst from stdin (exit 0)
smoke ok:   no result (exit 1)
smoke ok:   limit=0 rejected (exit 2)
smoke ok:   top=-1 rejected (exit 2)
smoke ok:   error JSON valid
smoke ok:   untrusted plugin refused (exit 2)
smoke ok:   legacy trust variable grants nothing (exit 2)
smoke ok:   plugins trust badjson (exit 0)
smoke ok:   plugins trust escape (exit 0)
smoke ok:   plugins inspect (exit 0)
smoke ok:   sandboxed plugin cannot read outside --root (exit 3)
smoke ok:   secret not leaked
smoke ok:   plugin non-JSON data rejected (exit 3)
smoke ok:   contract-failure JSON valid
smoke ok:   no traceback
smoke ok:   error classified agent_contract
smoke ok:   oversized --json refused (exit 3)
smoke ok:   size-refusal JSON valid
smoke ok:   size refusal classified, no partial output
smoke ok:   no traceback (size refusal)
smoke ok:   same search in text mode (exit 0)
=== overall: PASS
=== CPython 3.12.3 (python3.12)
compileall: ok
run 1: Ran 299 tests in 65.507s -> OK (skipped=1) (exit 0)
run 2: Ran 299 tests in 65.314s -> OK (skipped=1) (exit 0)
run 3: Ran 299 tests in 60.372s -> OK (skipped=1) (exit 0)
test_strict_json module: Ran 28 tests in 8.151s -> OK (exit 0)
test_strict_json_limits module: Ran 42 tests in 12.295s -> OK (exit 0)
test_strict_json_options module: Ran 17 tests in 0.003s -> OK (exit 0)
test_plugin_security module: Ran 60 tests in 25.513s -> OK (exit 0)
smoke ok:   version (exit 0)
smoke ok:   agents (exit 0)
smoke ok:   plugins (exit 0)
smoke ok:   run researcher --json (exit 0)
smoke ok:   researcher JSON valid
smoke ok:   pipe researcher,analyst --json (exit 0)
smoke ok:   pipe JSON valid
smoke ok:   analyst from stdin (exit 0)
smoke ok:   no result (exit 1)
smoke ok:   limit=0 rejected (exit 2)
smoke ok:   top=-1 rejected (exit 2)
smoke ok:   error JSON valid
smoke ok:   untrusted plugin refused (exit 2)
smoke ok:   legacy trust variable grants nothing (exit 2)
smoke ok:   plugins trust badjson (exit 0)
smoke ok:   plugins trust escape (exit 0)
smoke ok:   plugins inspect (exit 0)
smoke ok:   sandboxed plugin cannot read outside --root (exit 3)
smoke ok:   secret not leaked
smoke ok:   plugin non-JSON data rejected (exit 3)
smoke ok:   contract-failure JSON valid
smoke ok:   no traceback
smoke ok:   error classified agent_contract
smoke ok:   oversized --json refused (exit 3)
smoke ok:   size-refusal JSON valid
smoke ok:   size refusal classified, no partial output
smoke ok:   no traceback (size refusal)
smoke ok:   same search in text mode (exit 0)
=== overall: PASS
=== CPython 3.13.18 (python3.13)
compileall: ok
run 1: Ran 299 tests in 64.379s -> OK (skipped=1) (exit 0)
run 2: Ran 299 tests in 64.161s -> OK (skipped=1) (exit 0)
run 3: Ran 299 tests in 63.291s -> OK (skipped=1) (exit 0)
test_strict_json module: Ran 28 tests in 8.635s -> OK (exit 0)
test_strict_json_limits module: Ran 42 tests in 12.286s -> OK (exit 0)
test_strict_json_options module: Ran 17 tests in 0.003s -> OK (exit 0)
test_plugin_security module: Ran 60 tests in 26.697s -> OK (exit 0)
smoke ok:   version (exit 0)
smoke ok:   agents (exit 0)
smoke ok:   plugins (exit 0)
smoke ok:   run researcher --json (exit 0)
smoke ok:   researcher JSON valid
smoke ok:   pipe researcher,analyst --json (exit 0)
smoke ok:   pipe JSON valid
smoke ok:   analyst from stdin (exit 0)
smoke ok:   no result (exit 1)
smoke ok:   limit=0 rejected (exit 2)
smoke ok:   top=-1 rejected (exit 2)
smoke ok:   error JSON valid
smoke ok:   untrusted plugin refused (exit 2)
smoke ok:   legacy trust variable grants nothing (exit 2)
smoke ok:   plugins trust badjson (exit 0)
smoke ok:   plugins trust escape (exit 0)
smoke ok:   plugins inspect (exit 0)
smoke ok:   sandboxed plugin cannot read outside --root (exit 3)
smoke ok:   secret not leaked
smoke ok:   plugin non-JSON data rejected (exit 3)
smoke ok:   contract-failure JSON valid
smoke ok:   no traceback
smoke ok:   error classified agent_contract
smoke ok:   oversized --json refused (exit 3)
smoke ok:   size-refusal JSON valid
smoke ok:   size refusal classified, no partial output
smoke ok:   no traceback (size refusal)
smoke ok:   same search in text mode (exit 0)
=== overall: PASS
```

## 2. Warnings as errors (`-X dev -W error`), as root

Command: `cd tests && PYTHONPATH=../src <python> -X dev -W error -m unittest discover -s .`

```
CPython 3.9.25 -X dev -W error: Ran 299 tests in 49.587s  OK (skipped=1) 
CPython 3.10.20 -X dev -W error: Ran 299 tests in 50.762s  OK (skipped=1) 
CPython 3.11.18 -X dev -W error: Ran 299 tests in 57.624s  OK (skipped=1) 
CPython 3.12.3 -X dev -W error: Ran 299 tests in 62.047s  OK (skipped=1) 
CPython 3.13.18 -X dev -W error: Ran 299 tests in 65.441s  OK (skipped=1) 
```

## 3. Unprivileged user (`nobody`), warnings as errors

The tracked files were copied to `/tmp/xxagi-nobody`, owned by `nobody`.
Command: `runuser -u nobody -- env -i PATH=/usr/bin:/bin HOME=/nonexistent TMPDIR=/tmp sh -c "cd tests && PYTHONPATH=../src <python> -X dev -W error -m unittest discover -s ."`.
The uv-built 3.9 and 3.10 live under `/root` and aren't readable by
`nobody`, so only the system interpreters ran.

```
CPython 3.11.18 as nobody (uid 65534) -X dev -W error: Ran 299 tests in 57.183s  OK 
CPython 3.12.3 as nobody (uid 65534) -X dev -W error: Ran 299 tests in 66.233s  OK 
CPython 3.13.18 as nobody (uid 65534) -X dev -W error: Ran 299 tests in 65.623s  OK 
```

The first `nobody` run (before commit `d4d61df`) failed 1 test on each
interpreter: `test_process_creation_denied` expected `PermissionError`, but
for non-root `RLIMIT_NPROC=0` makes `fork()` fail first with
`BlockingIOError` (EAGAIN). The process was still denied, but the test's
expectation was too narrow. It now accepts either denial, and the new
`test_program_execution_denied_by_landlock` checks the Landlock execute rule
alone (exec without fork). The log above is the rerun.

## 4. Each module on its own

Command: `cd tests && PYTHONPATH=../src <python> -m unittest <module>`

```
CPython 3.9.25 test_analyst: Ran 21 tests in 0.127s OK 
CPython 3.9.25 test_cli: Ran 11 tests in 0.032s OK 
CPython 3.9.25 test_fs_security: Ran 26 tests in 0.110s OK (skipped=1) 
CPython 3.9.25 test_pipeline: Ran 22 tests in 2.468s OK 
CPython 3.9.25 test_plugin_security: Ran 60 tests in 22.609s OK 
CPython 3.9.25 test_plugins: Ran 36 tests in 7.595s OK 
CPython 3.9.25 test_researcher: Ran 26 tests in 0.302s OK 
CPython 3.9.25 test_strict_json: Ran 28 tests in 7.082s OK 
CPython 3.9.25 test_strict_json_limits: Ran 42 tests in 6.779s OK 
CPython 3.9.25 test_strict_json_options: Ran 17 tests in 0.005s OK 
CPython 3.9.25 test_subprocess: Ran 10 tests in 1.529s OK 
CPython 3.13.18 test_analyst: Ran 21 tests in 0.100s OK 
CPython 3.13.18 test_cli: Ran 11 tests in 0.026s OK 
CPython 3.13.18 test_fs_security: Ran 26 tests in 0.077s OK (skipped=1) 
CPython 3.13.18 test_pipeline: Ran 22 tests in 3.101s OK 
CPython 3.13.18 test_plugin_security: Ran 60 tests in 26.200s OK 
CPython 3.13.18 test_plugins: Ran 36 tests in 9.678s OK 
CPython 3.13.18 test_researcher: Ran 26 tests in 0.180s OK 
CPython 3.13.18 test_strict_json: Ran 28 tests in 8.557s OK 
CPython 3.13.18 test_strict_json_limits: Ran 42 tests in 13.298s OK 
CPython 3.13.18 test_strict_json_options: Ran 17 tests in 0.003s OK 
CPython 3.13.18 test_subprocess: Ran 10 tests in 2.031s OK 
```

## 5. Mutation check: does the suite detect a sandbox that does nothing?

`sandbox.apply_landlock` was edited to report full enforcement without
applying any rule, then `test_plugin_security` was run (CPython 3.13, root),
and the file was restored.

```
FAIL: test_cannot_signal_the_cli_process (test_plugin_security.CapabilityEnforcementTest.test_cannot_signal_the_cli_process)
FAIL: test_network_denied_unless_port_granted (test_plugin_security.CapabilityEnforcementTest.test_network_denied_unless_port_granted)
FAIL: test_plugin_cannot_modify_itself_or_its_approval (test_plugin_security.CapabilityEnforcementTest.test_plugin_cannot_modify_itself_or_its_approval) (target='/tmp/tmp2n9flwcn/_plugins/xxplug_e25a122a516a.py')
FAIL: test_plugin_cannot_modify_itself_or_its_approval (test_plugin_security.CapabilityEnforcementTest.test_plugin_cannot_modify_itself_or_its_approval) (target='/tmp/tmp2n9flwcn/cfg/plugins.json')
FAIL: test_process_creation_denied (test_plugin_security.CapabilityEnforcementTest.test_process_creation_denied)
FAIL: test_program_execution_denied_by_landlock (test_plugin_security.CapabilityEnforcementTest.test_program_execution_denied_by_landlock)
FAIL: test_read_outside_root_denied_even_with_read_root (test_plugin_security.CapabilityEnforcementTest.test_read_outside_root_denied_even_with_read_root)
FAIL: test_root_unreadable_without_read_root (test_plugin_security.CapabilityEnforcementTest.test_root_unreadable_without_read_root)
FAIL: test_symlink_from_root_to_outside_denied (test_plugin_security.CapabilityEnforcementTest.test_symlink_from_root_to_outside_denied)
FAIL: test_write_output_confined_to_approved_directory (test_plugin_security.CapabilityEnforcementTest.test_write_output_confined_to_approved_directory)
FAIL: test_writes_denied_without_capability (test_plugin_security.CapabilityEnforcementTest.test_writes_denied_without_capability) (target='/tmp/tmprl5c7hx2/root/x.txt')
FAIL: test_writes_denied_without_capability (test_plugin_security.CapabilityEnforcementTest.test_writes_denied_without_capability) (target='/tmp/tmprl5c7hx2/outside/x.txt')
FAIL: test_writes_denied_without_capability (test_plugin_security.CapabilityEnforcementTest.test_writes_denied_without_capability) (target='/tmp/tmprl5c7hx2/_plugins/x.py')
FAIL: test_best_effort_runs_without_isolation (test_plugin_security.SandboxFailClosedTest.test_best_effort_runs_without_isolation)
FAIL: test_old_landlock_without_tcp_rules_is_not_enough (test_plugin_security.SandboxFailClosedTest.test_old_landlock_without_tcp_rules_is_not_enough)
FAIL: test_required_isolation_unavailable_refuses_before_import (test_plugin_security.SandboxFailClosedTest.test_required_isolation_unavailable_refuses_before_import)
Ran 60 tests in 24.925s
FAILED (failures=16)
after restore: 0 changed source files
```

16 failures in 13 tests. Every Landlock-dependent enforcement test failed,
and so did the 3 fail-closed tests, which check the reported enforcement.
The 2 `CapabilityEnforcementTest` tests that still passed check the
context contents and temp-dir removal, which don't depend on Landlock.

## 6. Fresh install from the release archive

The archive was built with `git archive` from the commit before this section
was added. It was extracted into an empty directory, and installed with
`pip install <dir>` into new virtual environments. `xx` was run from `/`.
`scripts/release_check.sh` was then run from the extracted tree. The archive
listing contained no `__pycache__`, `.pyc`, `egg-info`, virtual
environment or editor files. The `egg-info` and `__pycache__` directories
in the extracted tree afterwards were created by `pip install` and the test
run.

```
CPython 3.9.25: pip install from archive: exit 0
CPython 3.9.25: xx --version -> xx 0.3.0
CPython 3.9.25: xx agents -> exit 0
CPython 3.9.25: xx plugins -> no plugins installed in entry-point group xxagi.agents
CPython 3.13.18: pip install from archive: exit 0
CPython 3.13.18: xx --version -> xx 0.3.0
CPython 3.13.18: xx agents -> exit 0
CPython 3.13.18: xx plugins -> no plugins installed in entry-point group xxagi.agents
release_check.sh from the extracted archive:
=== CPython 3.9.25 (/root/.local/share/uv/python/cpython-3.9-linux-x86_64-gnu/bin/python3.9)
run 1: Ran 299 tests in 46.585s -> OK (skipped=1) (exit 0)
run 2: Ran 299 tests in 47.586s -> OK (skipped=1) (exit 0)
run 3: Ran 299 tests in 47.488s -> OK (skipped=1) (exit 0)
test_strict_json module: Ran 28 tests in 6.918s -> OK (exit 0)
test_strict_json_limits module: Ran 42 tests in 6.613s -> OK (exit 0)
test_strict_json_options module: Ran 17 tests in 0.004s -> OK (exit 0)
test_plugin_security module: Ran 60 tests in 21.916s -> OK (exit 0)
=== CPython 3.13.18 (python3.13)
run 1: Ran 299 tests in 62.735s -> OK (skipped=1) (exit 0)
run 2: Ran 299 tests in 62.040s -> OK (skipped=1) (exit 0)
run 3: Ran 299 tests in 61.773s -> OK (skipped=1) (exit 0)
test_strict_json module: Ran 28 tests in 8.312s -> OK (exit 0)
test_strict_json_limits module: Ran 42 tests in 13.642s -> OK (exit 0)
test_strict_json_options module: Ran 17 tests in 0.003s -> OK (exit 0)
test_plugin_security module: Ran 60 tests in 25.904s -> OK (exit 0)
=== overall: PASS
```

The README plugin example (`mypkg` with `summarizer`, manifest shipped as
package data) was also installed with `pip install` into a CPython 3.13
venv next to XX-AGI and run end to end: `xx plugins` showed it as
`untrusted`; `xx plugins trust summarizer` pinned it; `xx run summarizer
"some long text" -o chars=9` printed `some long` (exit 0); `xx run
summarizer " "` printed `xx: summarizer: summarizer needs input` (exit 2).
