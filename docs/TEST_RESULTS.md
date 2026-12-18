# Test Results (Stage 0.2.2)

Recorded on Linux 6.18.44-fc-v2836 (x86_64),
2026-12-18. The logs below are copied verbatim from the runs. Nothing was
edited or re-typed.

## Test inventory: 221 tests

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
| `tests/test_subprocess.py` | 9 |
| **Total** | **221** |

New in 0.2.2: `tests/test_strict_json_limits.py` (42). No tests were
removed or modified.

## Interpreters tested

| Interpreter | Source |
|---|---|
| CPython 3.9.25 | uv-managed build (python-build-standalone) |
| CPython 3.10.20 | uv-managed build (python-build-standalone) |
| CPython 3.11.18 | system package |
| CPython 3.12.3 | system package |
| CPython 3.13.18 | system package |

**Not tested:** Windows, macOS, PyPy, CPython 3.14, non-x86_64.

## Baseline (0.2.1, clean extract of the verified ZIP, before any change)

Each interpreter: 179 tests, 3 consecutive runs, `OK (skipped=1)`;
`test_strict_json` 28/28; compileall ok.

## Three consecutive runs per interpreter, strict JSON modules, compile and CLI smoke tests

Command: `scripts/release_check.sh <python3.9> <python3.10> <python3.11> <python3.12> <python3.13>`

```
=== CPython 3.9.25 (/root/.local/share/uv/python/cpython-3.9-linux-x86_64-gnu/bin/python3.9)
compileall: ok
run 1: Ran 221 tests in 4.835s -> OK (skipped=1) (exit 0)
run 2: Ran 221 tests in 6.783s -> OK (skipped=1) (exit 0)
run 3: Ran 221 tests in 6.877s -> OK (skipped=1) (exit 0)
test_strict_json module: Ran 28 tests in 0.152s -> OK (exit 0)
test_strict_json_limits module: Ran 42 tests in 3.401s -> OK (exit 0)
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
run 1: Ran 221 tests in 6.535s -> OK (skipped=1) (exit 0)
run 2: Ran 221 tests in 5.262s -> OK (skipped=1) (exit 0)
run 3: Ran 221 tests in 6.747s -> OK (skipped=1) (exit 0)
test_strict_json module: Ran 28 tests in 0.112s -> OK (exit 0)
test_strict_json_limits module: Ran 42 tests in 3.914s -> OK (exit 0)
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
=== CPython 3.11.18 (/usr/bin/python3.11)
compileall: ok
run 1: Ran 221 tests in 12.370s -> OK (skipped=1) (exit 0)
run 2: Ran 221 tests in 14.120s -> OK (skipped=1) (exit 0)
run 3: Ran 221 tests in 14.646s -> OK (skipped=1) (exit 0)
test_strict_json module: Ran 28 tests in 0.133s -> OK (exit 0)
test_strict_json_limits module: Ran 42 tests in 11.028s -> OK (exit 0)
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
=== CPython 3.12.3 (/usr/bin/python3.12)
compileall: ok
run 1: Ran 221 tests in 10.617s -> OK (skipped=1) (exit 0)
run 2: Ran 221 tests in 12.842s -> OK (skipped=1) (exit 0)
run 3: Ran 221 tests in 12.939s -> OK (skipped=1) (exit 0)
test_strict_json module: Ran 28 tests in 0.087s -> OK (exit 0)
test_strict_json_limits module: Ran 42 tests in 8.290s -> OK (exit 0)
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
=== CPython 3.13.18 (/usr/local/bin/python3.13)
compileall: ok
run 1: Ran 221 tests in 9.705s -> OK (skipped=1) (exit 0)
run 2: Ran 221 tests in 11.070s -> OK (skipped=1) (exit 0)
run 3: Ran 221 tests in 12.234s -> OK (skipped=1) (exit 0)
test_strict_json module: Ran 28 tests in 0.077s -> OK (exit 0)
test_strict_json_limits module: Ran 42 tests in 8.990s -> OK (exit 0)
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
were done as root, which ignores file permissions. It's covered by the
unprivileged run below.

## Unprivileged user: all tests run, none skipped

Command: `runuser -u nobody -- python3 -m unittest discover -s tests -v` (CPython 3.13.18)

```
Ran 221 tests in 10.473s

OK
```

## Warnings as errors

Command: `python3 -X dev -W error -m unittest discover -s tests` (CPython 3.13.18)

```
Ran 221 tests in 10.676s

OK (skipped=1)
```

## New tests against the unmodified 0.2.1 source

`tests/test_strict_json_limits.py` copied into the extracted 0.2.1 tree.
The only change: `MAX_JSON_BYTES`, which doesn't exist in 0.2.1, is defined
in the test file. ERROR results are mostly calls to the new `max_bytes=`
API. FAIL results on tests that don't use new APIs show 0.2.1 behavior that
0.2.2 changes. Tests that check preserved behavior pass on both versions.

```
test_below_limit_succeeds ... ERROR
test_error_json_omits_oversized_steps ... ERROR
test_escaping_expansion_caught_at_output ... ERROR
test_huge_exception_message_is_clipped ... FAIL
test_oversized_data_is_contract_failure_via_cli ... ERROR
test_serialization_failure_writes_no_partial_stdout ... ERROR
test_container_changing_during_validation ... FAIL
test_cycles_detected_with_path ... ok
test_depth_exact_boundary_and_path ... ok
test_large_dict_rejected_without_temporary_children_list ... FAIL
test_large_list_rejected_without_temporary_children_list ... FAIL
test_large_valid_containers_accepted ... ok
test_node_limit_exact_boundary ... ok
test_shared_references_still_allowed ... ok
test_very_deep_nesting_is_iterative ... ok
test_buffer_never_far_beyond_limit ... ERROR
test_escaping_expansion_caught_by_final_check ... ERROR
test_malicious_objects_still_rejected_inside_large_values ... ERROR
test_message_clipping ... ERROR
test_refuses_relaxing_options ... 
  test_refuses_relaxing_options (name='ensure_ascii') ... FAIL
  test_refuses_relaxing_options (name='check_circular') ... FAIL
test_valid_json_immediately_below_and_at_limit ... 
  test_valid_json_immediately_below_and_at_limit (kw={}) ... ERROR
  test_valid_json_immediately_below_and_at_limit (kw={'indent': 2}) ... ERROR
test_value_changed_after_check_is_rejected_not_converted ... 
  test_value_changed_after_check_is_rejected_not_converted (fragment='unsupported type object') ... ERROR
  test_value_changed_after_check_is_rejected_not_converted (fragment='unsupported type Explodes') ... ERROR
  test_value_changed_after_check_is_rejected_not_converted (fragment='serialization failed: RuntimeError') ... ERROR
  test_value_changed_after_check_is_rejected_not_converted (fragment='serialization failed: ValueError') ... ERROR
test_largest_ascii_researcher_json_fits ... ok
test_oversized_cjk_json_is_refused_cleanly ... FAIL
test_budget_not_reached_in_normal_use ... ERROR
test_data_budget_stops_collection_with_warning ... ERROR
test_aggregate_counts_keys_and_nested_levels ... ERROR
test_dict_key_exact_boundary ... ERROR
test_dict_key_exceeding_limit ... ERROR
test_documented_default ... ok
test_exponential_shared_dag_rejected_quickly ... FAIL
test_integers_and_floats_count_toward_size ... ERROR
test_many_small_strings_exceed_aggregate ... ERROR
test_multibyte_bytes_not_characters ... 
  test_multibyte_bytes_not_characters (ch='é') ... ERROR
  test_multibyte_bytes_not_characters (ch='東') ... ERROR
  test_multibyte_bytes_not_characters (ch='😀') ... ERROR
test_multibyte_key ... ERROR
test_oversized_string_is_never_copied ... FAIL
test_shared_references_counted_per_occurrence ... ERROR
test_single_string_exact_boundary ... ERROR
test_size_is_exact_compact_utf8_for_plain_values ... 
  test_size_is_exact_compact_utf8_for_plain_values (value="{'a': ['x', 'é', '東', '😀', 1.5") ... FAIL
  test_size_is_exact_compact_utf8_for_plain_values (value="['ab', 'ab', 'ab', 'ab', 'ab',") ... FAIL
  test_size_is_exact_compact_utf8_for_plain_values (value="{'kkkkkkkkkkkkkkkkkkkkkkkkkkkk") ... FAIL
test_string_exceeding_limit ... ERROR
test_oversized_data_is_contract_failure ... ERROR
test_oversized_warnings_list ... FAIL
Ran 42 tests in 28.669s
FAILED (failures=13, errors=30)
```

## Fresh installation from the extracted release ZIP

The release archive (commit 0caaec3, built with `git archive`) was unzipped
into an empty directory. A new virtual environment was created per
interpreter and `pip install <extracted dir>` was run. Commands ran from
outside the source tree with `python -I`, so the installed copy was
imported. Then `scripts/release_check.sh` ran from the extracted tree. The
only file changed after that archive is this one (TEST_RESULTS.md), which
records these results.

```
== CPython 3.9.25: new venv, pip install <extracted ZIP>: exit 0
$ xx --version
xx 0.2.2
$ xx run --json analyst 'a b 3 4'
valid JSON, ok = True
exit 0
import from venv: 0.2.2 True MAX_JSON_BYTES = 16777216
== CPython 3.13.18: new venv, pip install <extracted ZIP>: exit 0
$ xx --version
xx 0.2.2
$ xx run --json analyst 'a b 3 4'
valid JSON, ok = True
exit 0
import from venv: 0.2.2 True MAX_JSON_BYTES = 16777216
== release_check.sh from the extracted tree (CPython 3.9.25 and 3.13.18)
      2 compileall: ok
      1 === overall: PASS
      1 === CPython 3.9.25 (/root/.local/share/uv/python/cpython-3.9-linux-x86_64-gnu/bin/python3.9)
      1 === CPython 3.13.18 (python3.13)
smoke ok lines: 42
release_check exit: 0
```

release_check.sh per-run lines from the extracted tree:

```
=== CPython 3.9.25 (/root/.local/share/uv/python/cpython-3.9-linux-x86_64-gnu/bin/python3.9)
run 1: Ran 221 tests in 4.698s -> OK (skipped=1) (exit 0)
run 2: Ran 221 tests in 5.672s -> OK (skipped=1) (exit 0)
run 3: Ran 221 tests in 5.256s -> OK (skipped=1) (exit 0)
test_strict_json module: Ran 28 tests in 0.099s -> OK (exit 0)
test_strict_json_limits module: Ran 42 tests in 3.073s -> OK (exit 0)
=== CPython 3.13.18 (python3.13)
run 1: Ran 221 tests in 9.882s -> OK (skipped=1) (exit 0)
run 2: Ran 221 tests in 10.267s -> OK (skipped=1) (exit 0)
run 3: Ran 221 tests in 12.406s -> OK (skipped=1) (exit 0)
test_strict_json module: Ran 28 tests in 0.110s -> OK (exit 0)
test_strict_json_limits module: Ran 42 tests in 7.935s -> OK (exit 0)
=== overall: PASS
```

## Reproduce

```bash
python -m unittest discover -s tests
python -m unittest discover -s tests -p test_strict_json_limits.py
scripts/release_check.sh python3        # or list several interpreters
```
