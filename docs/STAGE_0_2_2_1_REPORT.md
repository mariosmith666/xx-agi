# Stage 0.2.2.1 — Strict JSON Serializer Contract Fixes

## Scope

This release is a focused correction to the Stage 0.2.2 strict JSON layer. It
bounds caller-controlled formatting options and makes integer size accounting
exact. It does not add agents, autonomy, network access, shell access, or plugin
permissions.

## Changes

### Bounded formatting options

`strictjson.dumps()` now validates formatting options before constructing the
JSON encoder:

- `indent` is `None`, an exact integer from 0 through 8, or an exact string of
  at most 8 JSON-whitespace characters (`space`, TAB, LF, CR).
- `separators` is an exact two-item tuple of strings. The item separator must
  be a comma followed by no more than 4 JSON-whitespace characters; the key
  separator must be a colon followed by no more than 4 JSON-whitespace
  characters.
- `sort_keys` must be an exact `bool`.
- `skipkeys=True` is rejected so invalid keys cannot be silently omitted.
- `max_bytes` must be a positive exact integer and cannot exceed the global
  `MAX_JSON_BYTES` ceiling. Booleans are rejected even though `bool` is an
  `int` subclass in Python.
- Existing unsafe/converting options remain refused.

These bounds prevent large indentation settings and malformed whitespace
options from causing excessive pre-limit allocations or invalid JSON output.

### Exact integer accounting

The approximate `_int_digits_lower_bound()` was replaced with
`_int_decimal_digits()`. It uses a logarithmic estimate corrected by bounded
integer comparisons, avoiding conversion of an integer to text. The existing
4,096-bit integer ceiling remains in place. Negative signs are counted
explicitly. `check()` now rejects collections whose exact integer digit
contribution exceeds the configured compact-size budget.

## Origin and integration

The code changes (`strictjson.py`, the version number, `tests/test_strict_json_options.py`, and the SECURITY_MODEL/ARCHITECTURE wording) came from an externally prepared package, `XX-AGI-Stage-0.2.2.1-JSON-Serializer-Fixes.zip` (SHA-256 `98eaa546517d83caead43b24276d601b69b7c3d783aef9bf15fa9322e52dafd1`, checksum verified). That package was reviewed and re-verified independently before integration. Compared with 0.2.2 it changed only the files listed above plus docs. Its commit (`72597b7`) was never pushed, so this branch is built on the published 0.2.2 commit (`806b4e8`) instead.

Corrections made during integration:

| Issue in the package | Fix |
|---|---|
| `tests/test_strict_json_options.py` didn't import `helpers`, so run alone it failed with `ModuleNotFoundError: xxagi` unless the package was installed; it only passed in the full suite because other modules set the path first | added `import helpers` like the other modules. Every module now also passes when run alone, on all 5 interpreters |
| Archive's top folder still named for 0.2.2; it contained `src/xxagi.egg-info` build output | archive rebuilt with `git archive` from the commit |
| README still said Stage 0.2.2 and 221 tests | updated to 0.2.2.1 and 238 tests |
| ARCHITECTURE said indentation is "limited to 8 levels" | corrected: at most 8 spaces (or 8 JSON-whitespace characters) per nesting level; depth is still limited to 64 |
| `release_check.sh` didn't run the new module separately | added |
| Report gave both 86 and 87 strict JSON tests | 87 (28 + 42 + 17) |
| Report said a combined test run stalled in `test_error_exit_codes` | not reproduced: 15 of 15 combined runs on 5 interpreters finished (see below). The stall was in the package author's environment |

## Behavior changes

- `strictjson.dumps()` validates `indent`, `separators`, `sort_keys` and `skipkeys` before it creates the encoder, and raises `TypeError` or `ValueError` for invalid values. The CLI's own call (`indent=2`) is unaffected. Agents and plugins can't pass these options.
- `check()` and `dumps()` raise `TypeError` or `ValueError` for a `max_bytes` that isn't a positive exact int **no greater than `MAX_JSON_BYTES`**. Earlier versions accepted any value, including larger ones.
- `check()` now counts integers exactly. In 0.2.2 it under-counted, by up to half for two-digit numbers: `[10]*1000` counted as 2,001 bytes instead of 3,001. The final streamed size check in `dumps()` still caught any output over the limit, so oversized output never got out. But in text mode, `Result.data` could pass validation while somewhat over the limit. Data near the limit that has many integers can now be rejected as `agent_contract` where 0.2.2 accepted it.

## Defects confirmed against 0.2.2 (same probe on both versions)

| Input | 0.2.2 | 0.2.2.1 |
|---|---|---|
| `dumps([1,2], separators=("x", ":"))` | returned invalid JSON | `ValueError` |
| `dumps([1], indent="\x00")` | returned invalid JSON | `ValueError` |
| `dumps({"a": 1}, skipkeys=True)` | accepted | `ValueError` |
| `dumps(10-deep list, indent=" "*2_000_000)` | refused, peak 62 MB | refused before encoding, peak 2 MB |
| `check([10]*1000)` (true compact size 3,001) | 2,001 | 3,001 |

`tests/test_strict_json_options.py` run against unmodified 0.2.2: 30 failures, 23 errors, so the tests detect the old behavior.

## Verification (all executed; logs in TEST_RESULTS.md)

CPython 3.9.25, 3.10.20, 3.11.18, 3.12.3 and 3.13.18, Linux x86_64:

- 238 tests (221 + 17 new). Three consecutive full runs per interpreter (15 runs): all `OK (skipped=1)`. The skip is the root-only permission test.
- `test_strict_json` (28), `test_strict_json_limits` (42) and `test_strict_json_options` (17), each run separately on each interpreter: all OK.
- Every test module run alone, on each interpreter: all OK.
- `compileall` OK; 105 of 105 CLI smoke tests.
- `-X dev -W error` (3.13.18): 238 OK.
- Unprivileged user `nobody` (3.13.18): 238 run, 0 skipped, OK.
- `_int_decimal_digits` against `len(str(v))` for 215,596 integers, including 10^k−1, 10^k and 10^k+1 (and negatives) for every k ≤ 1233, every 2^b−1 and −2^(b−1) for b ≤ 4096, and 200,000 random values: 0 mismatches on 3.9 and on 3.13.
- Fresh install from the release ZIP on 3.9 and 3.13 (see TEST_RESULTS.md).

Not tested: Windows, macOS, PyPy, CPython 3.14, non-x86_64.

## Remaining limitations

- Trusted plugins still execute in-process with the host user's permissions;
  this work does not sandbox them.
- Concurrent mutation of returned objects from another thread during
  validation/serialization is not guaranteed to be detected in every case.
- Serialization may allocate several times the size of a large individual
  string while escaping it, even though output is counted incrementally.
- The existing 16 MiB global limit remains fixed.
- All unresolved filesystem, plugin identity, and cross-platform risks from
  the Stage 0.2 and 0.2.1 reports remain.

## Release status

Version: `0.2.2.1`. Branch `claude/stage-0.2.2.1-json-serializer-fixes`.

This package is prepared for independent review. It is not a claim of
production security, and Stage 0.3 has not started.
