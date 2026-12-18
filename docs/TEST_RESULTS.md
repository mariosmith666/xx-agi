# Test Results (Stage 0.2.1)

Recorded on Linux 6.18.44-fc-v2836 (x86_64),
2026-12-18. The logs below are copied verbatim from the runs. Nothing was
edited or re-typed.

## Test inventory: 179 tests

| Module | Tests |
|---|---|
| `tests/test_analyst.py` | 21 |
| `tests/test_cli.py` | 11 |
| `tests/test_fs_security.py` | 26 |
| `tests/test_pipeline.py` | 22 |
| `tests/test_plugins.py` | 36 |
| `tests/test_researcher.py` | 26 |
| `tests/test_strict_json.py` | 28 |
| `tests/test_subprocess.py` | 9 |
| **Total** | **179** |

New in 0.2.1: `tests/test_strict_json.py` (28) and one test in
`tests/test_plugins.py` (metaclass raising during plugin validation). One
expected-message fragment in `tests/test_plugins.py` was updated (see
STAGE_0_2_1_REPORT.md §3). No tests were removed.

## Interpreters tested

| Interpreter | Source |
|---|---|
| CPython 3.9.25 | uv-managed build (python-build-standalone) |
| CPython 3.10.20 | uv-managed build (python-build-standalone) |
| CPython 3.11.18 | system package |
| CPython 3.12.3 | system package |
| CPython 3.13.18 | system package |

**Not tested:** Windows, macOS, PyPy, CPython 3.14, non-x86_64.

## Three consecutive runs per interpreter, strict JSON regression module, compile and CLI smoke tests

Command: `scripts/release_check.sh <python3.9> <python3.10> <python3.11> <python3.12> <python3.13>`

```
=== CPython 3.9.25 (/root/.local/share/uv/python/cpython-3.9-linux-x86_64-gnu/bin/python3.9)
compileall: ok
run 1: Ran 179 tests in 2.059s -> OK (skipped=1) (exit 0)
run 2: Ran 179 tests in 1.540s -> OK (skipped=1) (exit 0)
run 3: Ran 179 tests in 1.578s -> OK (skipped=1) (exit 0)
strict JSON regression module: Ran 28 tests in 0.089s -> OK (exit 0)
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
=== CPython 3.10.20 (/root/.local/share/uv/python/cpython-3.10-linux-x86_64-gnu/bin/python3.10)
compileall: ok
run 1: Ran 179 tests in 1.939s -> OK (skipped=1) (exit 0)
run 2: Ran 179 tests in 2.206s -> OK (skipped=1) (exit 0)
run 3: Ran 179 tests in 2.184s -> OK (skipped=1) (exit 0)
strict JSON regression module: Ran 28 tests in 0.136s -> OK (exit 0)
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
=== CPython 3.11.18 (/usr/bin/python3.11)
compileall: ok
run 1: Ran 179 tests in 2.252s -> OK (skipped=1) (exit 0)
run 2: Ran 179 tests in 1.756s -> OK (skipped=1) (exit 0)
run 3: Ran 179 tests in 1.870s -> OK (skipped=1) (exit 0)
strict JSON regression module: Ran 28 tests in 0.086s -> OK (exit 0)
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
=== CPython 3.12.3 (/usr/bin/python3.12)
compileall: ok
run 1: Ran 179 tests in 2.346s -> OK (skipped=1) (exit 0)
run 2: Ran 179 tests in 2.415s -> OK (skipped=1) (exit 0)
run 3: Ran 179 tests in 1.986s -> OK (skipped=1) (exit 0)
strict JSON regression module: Ran 28 tests in 0.137s -> OK (exit 0)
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
=== CPython 3.13.18 (/usr/local/bin/python3.13)
compileall: ok
run 1: Ran 179 tests in 1.808s -> OK (skipped=1) (exit 0)
run 2: Ran 179 tests in 2.004s -> OK (skipped=1) (exit 0)
run 3: Ran 179 tests in 2.076s -> OK (skipped=1) (exit 0)
strict JSON regression module: Ran 28 tests in 0.089s -> OK (exit 0)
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
=== overall: PASS
```

The one skip in each full-suite run above is `test_real_chmod_000`: these
runs were done as root, which ignores file permissions. It's covered by the
unprivileged run below.

## Unprivileged user: all tests run, none skipped

Command: `runuser -u nobody -- python3 -m unittest discover -s tests -v` (CPython 3.13.18)

```
Ran 179 tests in 1.786s

OK
```

## Strict warnings

Command: `python3 -X dev -W error -m unittest discover -s tests` (CPython 3.13.18)

```
Ran 179 tests in 1.865s

OK (skipped=1)
```

## Defect detection: new tests against the unmodified Stage 0.2 code

The 7 CLI-level tests of `PluginStrictJsonTest`, run against the Stage 0.2
source from `XX-AGI-Stage-0.2-Remediation.zip`:

```
test_agent_error_with_failing_str_is_controlled ... ERROR
test_builtin_json_output_still_strict ... ok
test_data_mutated_after_validation_is_caught_at_output ... ERROR
test_exception_with_failing_str_is_controlled ... ERROR
test_invalid_structured_data_is_controlled_contract_failure ... (16 failing sub-cases)
test_json_output_after_contract_failure_in_pipeline ... ERROR
test_valid_nested_json_from_plugin ... ok
Ran 7 tests
FAILED (failures=16, errors=6)
```

The two passing tests check that valid output is preserved, which is
expected on both versions. All 7 pass on 0.2.1.

## Reproduce

```bash
python -m unittest discover -s tests
python -m unittest discover -s tests -p test_strict_json.py
scripts/release_check.sh python3        # or list several interpreters
```
