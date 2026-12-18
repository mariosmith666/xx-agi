# Test Results (Stage 0.2.2.1)

Recorded on Linux 6.18.44-fc-v2836 (x86_64), 2026-12-18.
The logs below are copied verbatim from the runs. Nothing was edited or
re-typed.

## Test inventory: 238 tests

| Module | Tests |
|---|---|
| `tests/test_analyst.py` | 21 |
| `tests/test_cli.py` | 11 |
| `tests/test_fs_security.py` | 26 |
| `tests/test_pipeline.py` | 22 |
| `tests/test_plugins.py` | 36 |
| `tests/test_researcher.py` | 26 |
| `tests/test_strict_json.py` | 28 |
| `tests/test_strict_json_limits.py` | 42 |
| `tests/test_strict_json_options.py` | 17 |
| `tests/test_subprocess.py` | 9 |
| **Total** | **238** |

New in 0.2.2.1: `tests/test_strict_json_options.py` (17). No tests were
removed or modified, apart from the `import helpers` line added to the new
module during integration.

## Interpreters tested

CPython 3.9.25 and 3.10.20 (uv-managed builds), 3.11.18, 3.12.3 and 3.13.18
(system packages). **Not tested:** Windows, macOS, PyPy, CPython 3.14,
non-x86_64.

## Three consecutive runs per interpreter, strict JSON modules, compile and CLI smoke tests

Command: `scripts/release_check.sh <python3.9> <python3.10> <python3.11> <python3.12> <python3.13>`

```
=== CPython 3.9.25 (/root/.local/share/uv/python/cpython-3.9-linux-x86_64-gnu/bin/python3.9)
compileall: ok
run 1: Ran 238 tests in 5.971s -> OK (skipped=1) (exit 0)
run 2: Ran 238 tests in 5.911s -> OK (skipped=1) (exit 0)
run 3: Ran 238 tests in 5.766s -> OK (skipped=1) (exit 0)
test_strict_json module: Ran 28 tests in 0.087s -> OK (exit 0)
test_strict_json_limits module: Ran 42 tests in 4.237s -> OK (exit 0)
test_strict_json_options module: Ran 17 tests in 0.004s -> OK (exit 0)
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
smoke ok:   plugin non-JSON data rejected (exit 3)
smoke ok:   contract-failure JSON valid
smoke ok:   no traceback
smoke ok:   error classified agent_contract
smoke ok:   oversized --json refused (exit 3)
smoke ok:   size-refusal JSON valid
smoke ok:   size refusal classified, no partial output
smoke ok:   no traceback (size refusal)
smoke ok:   same search in text mode (exit 0)
=== CPython 3.10.20 (/root/.local/share/uv/python/cpython-3.10-linux-x86_64-gnu/bin/python3.10)
compileall: ok
run 1: Ran 238 tests in 6.363s -> OK (skipped=1) (exit 0)
run 2: Ran 238 tests in 6.563s -> OK (skipped=1) (exit 0)
run 3: Ran 238 tests in 6.466s -> OK (skipped=1) (exit 0)
test_strict_json module: Ran 28 tests in 0.089s -> OK (exit 0)
test_strict_json_limits module: Ran 42 tests in 4.494s -> OK (exit 0)
test_strict_json_options module: Ran 17 tests in 0.004s -> OK (exit 0)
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
smoke ok:   plugin non-JSON data rejected (exit 3)
smoke ok:   contract-failure JSON valid
smoke ok:   no traceback
smoke ok:   error classified agent_contract
smoke ok:   oversized --json refused (exit 3)
smoke ok:   size-refusal JSON valid
smoke ok:   size refusal classified, no partial output
smoke ok:   no traceback (size refusal)
smoke ok:   same search in text mode (exit 0)
=== CPython 3.11.18 (python3.11)
compileall: ok
run 1: Ran 238 tests in 13.245s -> OK (skipped=1) (exit 0)
run 2: Ran 238 tests in 13.141s -> OK (skipped=1) (exit 0)
run 3: Ran 238 tests in 13.281s -> OK (skipped=1) (exit 0)
test_strict_json module: Ran 28 tests in 0.088s -> OK (exit 0)
test_strict_json_limits module: Ran 42 tests in 11.884s -> OK (exit 0)
test_strict_json_options module: Ran 17 tests in 0.003s -> OK (exit 0)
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
smoke ok:   plugin non-JSON data rejected (exit 3)
smoke ok:   contract-failure JSON valid
smoke ok:   no traceback
smoke ok:   error classified agent_contract
smoke ok:   oversized --json refused (exit 3)
smoke ok:   size-refusal JSON valid
smoke ok:   size refusal classified, no partial output
smoke ok:   no traceback (size refusal)
smoke ok:   same search in text mode (exit 0)
=== CPython 3.12.3 (python3.12)
compileall: ok
run 1: Ran 238 tests in 11.537s -> OK (skipped=1) (exit 0)
run 2: Ran 238 tests in 12.435s -> OK (skipped=1) (exit 0)
run 3: Ran 238 tests in 11.171s -> OK (skipped=1) (exit 0)
test_strict_json module: Ran 28 tests in 0.115s -> OK (exit 0)
test_strict_json_limits module: Ran 42 tests in 9.431s -> OK (exit 0)
test_strict_json_options module: Ran 17 tests in 0.003s -> OK (exit 0)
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
smoke ok:   plugin non-JSON data rejected (exit 3)
smoke ok:   contract-failure JSON valid
smoke ok:   no traceback
smoke ok:   error classified agent_contract
smoke ok:   oversized --json refused (exit 3)
smoke ok:   size-refusal JSON valid
smoke ok:   size refusal classified, no partial output
smoke ok:   no traceback (size refusal)
smoke ok:   same search in text mode (exit 0)
=== CPython 3.13.18 (python3.13)
compileall: ok
run 1: Ran 238 tests in 13.266s -> OK (skipped=1) (exit 0)
run 2: Ran 238 tests in 12.018s -> OK (skipped=1) (exit 0)
run 3: Ran 238 tests in 11.879s -> OK (skipped=1) (exit 0)
test_strict_json module: Ran 28 tests in 0.086s -> OK (exit 0)
test_strict_json_limits module: Ran 42 tests in 10.034s -> OK (exit 0)
test_strict_json_options module: Ran 17 tests in 0.003s -> OK (exit 0)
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

The one skip in each full-suite run is `test_real_chmod_000`: these runs
were done as root, which ignores file permissions.

## Each test module run alone

Command: `python -m unittest discover -s tests -p <module>.py` for every module, on every interpreter.

```
Python 3.9.25: each module alone -> all OK
Python 3.10.20: each module alone -> all OK
Python 3.11.18: each module alone -> all OK
Python 3.12.3: each module alone -> all OK
Python 3.13.18: each module alone -> all OK
```

## Unprivileged user: all tests run, none skipped

Command: `runuser -u nobody -- python3.13 -m unittest discover -s tests -v`

```
Ran 238 tests in 13.722s

OK
```

## Warnings as errors

Command: `python3.13 -X dev -W error -m unittest discover -s tests`

```
Ran 238 tests in 12.850s

OK (skipped=1)
```

## Exact integer digit count vs `len(str(v))`

```
CPython 3.9.25: 215596 integers checked, mismatches: 0
CPython 3.13.18: 215596 integers checked, mismatches: 0
```

## New options tests against unmodified 0.2.2

```
Ran 17 tests in 0.018s

FAILED (failures=30, errors=23)
```

## Fresh installation from the extracted release ZIP

The release archive (commit 8d8718f, built with `git archive`) was unzipped
into an empty directory. A new virtual environment was created per
interpreter and `pip install <extracted dir>` was run. Commands ran from
outside the source tree with `python -I`, so the installed copy was
imported. Then `scripts/release_check.sh` ran from the extracted tree. The
only file changed after that archive is this one (TEST_RESULTS.md), which
records these results.

```
== CPython 3.9.25: new venv, pip install <extracted ZIP>: exit 0
$ xx --version
xx 0.2.2.1
$ xx run --json analyst 'a b 3 4'
valid JSON, ok = True
import from venv: 0.2.2.1 True
== CPython 3.13.18: new venv, pip install <extracted ZIP>: exit 0
$ xx --version
xx 0.2.2.1
$ xx run --json analyst 'a b 3 4'
valid JSON, ok = True
import from venv: 0.2.2.1 True
== release_check.sh from the extracted tree (CPython 3.9.25 and 3.13.18)
release_check exit: 0
smoke ok lines: 42
```

release_check.sh per-run lines from the extracted tree:

```
=== CPython 3.9.25 (/root/.local/share/uv/python/cpython-3.9-linux-x86_64-gnu/bin/python3.9)
run 1: Ran 238 tests in 5.994s -> OK (skipped=1) (exit 0)
run 2: Ran 238 tests in 6.087s -> OK (skipped=1) (exit 0)
run 3: Ran 238 tests in 6.188s -> OK (skipped=1) (exit 0)
test_strict_json module: Ran 28 tests in 0.111s -> OK (exit 0)
test_strict_json_limits module: Ran 42 tests in 4.299s -> OK (exit 0)
test_strict_json_options module: Ran 17 tests in 0.005s -> OK (exit 0)
=== CPython 3.13.18 (python3.13)
run 1: Ran 238 tests in 12.401s -> OK (skipped=1) (exit 0)
run 2: Ran 238 tests in 11.879s -> OK (skipped=1) (exit 0)
run 3: Ran 238 tests in 12.517s -> OK (skipped=1) (exit 0)
test_strict_json module: Ran 28 tests in 0.077s -> OK (exit 0)
test_strict_json_limits module: Ran 42 tests in 11.502s -> OK (exit 0)
test_strict_json_options module: Ran 17 tests in 0.003s -> OK (exit 0)
=== overall: PASS
```

## Reproduce

```bash
python -m unittest discover -s tests
scripts/release_check.sh python3        # or list several interpreters
```
