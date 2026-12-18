# Test Results (Stage 0.2)

Recorded on Linux 6.18.44-fc-v2836 (x86_64),
2026-12-18. The logs below are copied verbatim from the runs. Nothing was
edited or re-typed.

## Test inventory: 150 tests

| Module | Tests |
|---|---|
| `tests/test_analyst.py` | 21 |
| `tests/test_cli.py` | 11 |
| `tests/test_fs_security.py` | 26 |
| `tests/test_pipeline.py` | 22 |
| `tests/test_plugins.py` | 35 |
| `tests/test_researcher.py` | 26 |
| `tests/test_subprocess.py` | 9 |
| **Total** | **150** |

`tests/test_cli.py` holds the 11 Stage 0.1 tests (2 edits, see
STAGE_0_2_REPORT.md §4). The remaining 139 tests are new in Stage 0.2.

## Interpreters tested

| Interpreter | Source |
|---|---|
| CPython 3.9.25 | uv-managed build (python-build-standalone) |
| CPython 3.10.20 | uv-managed build (python-build-standalone) |
| CPython 3.11.18 | system package |
| CPython 3.12.3 | system package |
| CPython 3.13.18 | system package |

**Not tested:** Windows, macOS, PyPy, CPython 3.14, non-x86_64.

## Three consecutive full-suite runs per interpreter, compile and CLI smoke tests

Command: `scripts/release_check.sh <python3.9> <python3.10> <python3.11> <python3.12> <python3.13>`

```
=== CPython 3.9.25 (/root/.local/share/uv/python/cpython-3.9-linux-x86_64-gnu/bin/python3.9)
compileall: ok
run 1: Ran 150 tests in 1.608s -> OK (skipped=1) (exit 0)
run 2: Ran 150 tests in 1.593s -> OK (skipped=1) (exit 0)
run 3: Ran 150 tests in 1.603s -> OK (skipped=1) (exit 0)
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
=== CPython 3.10.20 (/root/.local/share/uv/python/cpython-3.10-linux-x86_64-gnu/bin/python3.10)
compileall: ok
run 1: Ran 150 tests in 1.777s -> OK (skipped=1) (exit 0)
run 2: Ran 150 tests in 1.865s -> OK (skipped=1) (exit 0)
run 3: Ran 150 tests in 1.759s -> OK (skipped=1) (exit 0)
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
=== CPython 3.11.18 (/usr/bin/python3.11)
compileall: ok
run 1: Ran 150 tests in 1.746s -> OK (skipped=1) (exit 0)
run 2: Ran 150 tests in 1.801s -> OK (skipped=1) (exit 0)
run 3: Ran 150 tests in 1.757s -> OK (skipped=1) (exit 0)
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
=== CPython 3.12.3 (/usr/bin/python3.12)
compileall: ok
run 1: Ran 150 tests in 1.911s -> OK (skipped=1) (exit 0)
run 2: Ran 150 tests in 1.906s -> OK (skipped=1) (exit 0)
run 3: Ran 150 tests in 1.877s -> OK (skipped=1) (exit 0)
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
=== CPython 3.13.18 (/usr/local/bin/python3.13)
compileall: ok
run 1: Ran 150 tests in 1.749s -> OK (skipped=1) (exit 0)
run 2: Ran 150 tests in 1.757s -> OK (skipped=1) (exit 0)
run 3: Ran 150 tests in 1.780s -> OK (skipped=1) (exit 0)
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
=== overall: PASS
```

The one skip in every run above is `test_real_chmod_000`: the runs were done
as root, and root ignores file permissions. It's covered by the unprivileged
run below.

## Unprivileged user (all tests run, 0 skipped)

Command: `runuser -u nobody -- python3 -m unittest discover -s tests` (CPython 3.13.18)

```
----------------------------------------------------------------------
Ran 150 tests in 1.916s

OK
```

## Strict warnings (unclosed files, resource leaks, deprecations raise errors)

Command: `python3 -X dev -W error -m unittest discover -s tests` (CPython 3.13.18)

```
----------------------------------------------------------------------
Ran 150 tests in 1.810s

OK (skipped=1)
```

## Stage 0.1 baseline (before remediation)

| Interpreter | Result |
|---|---|
| CPython 3.9.25 | FAILED: 11 tests, 1 error (`TypeError: entry_points() got an unexpected keyword argument 'group'`) |
| CPython 3.10.20 – 3.13.18 | 11 tests, OK |

## Reproduce

```bash
python -m unittest discover -s tests
scripts/release_check.sh python3        # or list several interpreters
```
