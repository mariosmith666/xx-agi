# Stage 0.2.1 Report: Strict JSON Contract Fix

> Historical record of the 0.2.1 release. Size and memory bounds were added
> in 0.2.2. See [STAGE_0_2_2_REPORT.md](STAGE_0_2_2_REPORT.md).

Version 0.2.1. Starting point: `XX-AGI-Stage-0.2-Remediation.zip` (SHA-256
`3e5dde4b2393373b0728f9d6b2fc94795684fed2fe4ca07cdc4e5e2be6b2f5f6`, verified),
identical to commit `78f50e7`.

## 1. Defect

`validate_result()` (`src/xxagi/agent.py`) called
`json.dumps(result.data, allow_nan=False, default=str)`, and the CLI's
`_dump()` (`src/xxagi/cli.py`) called
`json.dump(obj, sys.stdout, indent=2, default=str, allow_nan=False)`.

`default=str` converts any unsupported object by calling its `__str__`, so:

- unsupported objects were **accepted** and emitted as strings;
- an object whose `__str__` raises made validation raise that exception,
  which nothing caught: **uncaught traceback**, exit 1.

### Reproduction against the Stage 0.2 code

Run with a real installed plugin (dist-info metadata, trusted through
`XXAGI_TRUSTED_PLUGINS`), in both text and `--json` modes:

| Plugin returns | Stage 0.2 | Stage 0.2.1 |
|---|---|---|
| `data={"v": Weird()}` | exit 0, emitted `"<probe_plugin.Weird object at 0x7f…>"` | exit 3, `agent_contract`: `Result.data['v']: unsupported type Weird` |
| `data={"a": [{"b": {Weird()}}]}` (a set) | exit 0, set stringified | exit 3: `Result.data['a'][0]['b']: unsupported type set` |
| `data={"v": BadStr()}` (raising `__str__`) | **uncaught `RuntimeError`, traceback, exit 1** | exit 3: `Result.data['v']: unsupported type BadStr` |
| `data` with a reference cycle | exit 3 (correct, generic message) | exit 3: `Result.data['self']: circular reference` |
| `data={"v": 10**5000}` | exit 3 (from Python's int digit limit) | exit 3: `integer larger than 4096 bits` |
| `data={1: "a"}` | exit 0, key silently rewritten to `"1"` | exit 3: `dict key of type int (JSON keys must be str)` |
| `output="bad \udcff"` | exit 0 (invalid Unicode in output) | exit 3: `Result.output is not valid Unicode (lone surrogate)` |
| `Result` subclass with a raising property | **uncaught `RuntimeError`, traceback, exit 1** | exit 3: `run() returned EvilResult, expected Result` |

Found during the same review and fixed, because they are the same failure
class (agent code running while an error is being reported):

| Path | Stage 0.2 | Stage 0.2.1 |
|---|---|---|
| Plugin raises an exception whose `__str__` raises | **uncaught `RuntimeError` while formatting the error** | exit 3, `"BadExc: <exception message unavailable: __str__ failed>"` |
| Plugin raises an `AgentError` whose `__str__` raises | **uncaught `RuntimeError`** | exit 2, controlled message |
| Plugin class whose metaclass raises on attribute access | **uncaught `RuntimeError`, which broke every command**, including built-ins | rejected and reported; built-ins keep working |

## 2. Fix

New module `src/xxagi/strictjson.py`. Justification: one strict validator
shared by result validation and CLI output, instead of two copies.

- `check(value)`: an iterative walk that accepts only **exact** `dict` (with `str`
  keys), `list`, `tuple`, `str` (valid Unicode), `int` (≤ 4096 bits), finite
  `float`, `bool` and `None`. It limits depth to 64 and the total to
  1,000,000 values, detects reference cycles (shared non-cyclic references
  are allowed), and raises `StrictJSONError` with the exact path. It never
  calls a method, property or metaclass hook of a checked value. Type names
  are read through `type.__dict__["__name__"]`.
- `dumps(value, **kw)`: `check()`, then `json.dumps(..., allow_nan=False)`.
  It refuses `default=`, `cls=` and `allow_nan=`.
- `describe_exception(exc)`: formats agent exceptions and survives a failing
  `__str__`.

Changes:

| Requirement | Implementation |
|---|---|
| 1. Remove `default=str` from `validate_result()` | Replaced by `strictjson.check()` on `data` and `warnings` |
| 2. Reject unsupported objects | Exact-type allow-list; subclasses rejected as well |
| 3. Catch and classify serialization failures | `StrictJSONError` → `AgentFailure(kind="contract")`; validation can't raise anything else |
| 4. Remove `default=str` from CLI output | `_dump()` and `_error_json()` use `strictjson.dumps()` |
| 5. Controlled `AgentFailure` for invalid results | Exit 3, JSON `error.type = "agent_contract"` with path; also `type(result) is Result` and exact field types |
| 6. Preserve valid JSON and schemas | Output shapes unchanged; tuples still become arrays; all built-in output passes the strict check |
| 7. No traceback or crash from serialization | Documents are serialized fully before writing. Data mutated after validation becomes a `serialization` error (exit 3) with exactly one JSON document on stdout |

A static test (`StrictSourceTest`) fails if any `json.dump(s)` call in `src/`
passes `default=`, so the defect can't silently return.

## 3. Changed files

| File | Change |
|---|---|
| `src/xxagi/strictjson.py` | **New**: strict validator, `dumps`, `describe_exception`, `type_name` |
| `src/xxagi/agent.py` | `validate_result()` uses exact types and `strictjson`; no `json`/`default=str` |
| `src/xxagi/cli.py` | `_dump`/`_error_json` strict and write-after-serialize; `serialization` error class; safe exception formatting |
| `src/xxagi/registry.py` | Safe exception formatting; plugin-validation exceptions of any type are contained |
| `src/xxagi/__init__.py`, `pyproject.toml` | Version 0.2.1 |
| `tests/test_strict_json.py` | **New**: 28 tests |
| `tests/test_plugins.py` | +1 test (metaclass raising during plugin validation). One expected-message fragment updated (`"not JSON-serializable"` → `"non-finite float nan"`). Same behavior: still exit 3, contract failure. No test removed. |
| `scripts/release_check.sh` | Runs the strict-JSON module separately; adds an installed-plugin non-JSON smoke test (exit 3, valid JSON, no traceback, classified) |
| `README.md`, `docs/ARCHITECTURE.md`, `docs/SECURITY_MODEL.md`, `docs/STAGE_0_2_REPORT.md` (historical note), `docs/TEST_RESULTS.md`, this report | Documentation |

There are no new dependencies or agents, and no changes to plugin trust or
filesystem behavior.

## 4. Behavior changes

- `Result.data` and `Result.warnings` must be strict JSON as defined above.
  Previously accepted but non-strict values (custom objects, sets, bytes,
  non-`str` keys, `str`/`int`/`dict` subclasses including `IntEnum` and
  `OrderedDict`, ints over 4096 bits) are now contract failures (exit 3).
- `run()` must return exactly `Result`, not a subclass.
- `Result.output` must be valid Unicode.
- New JSON error type `serialization`.
- The contract-failure message for NaN changed from
  `Result.data is not JSON-serializable: Out of range float values...` to
  `not strict JSON: Result.data['v']: non-finite float nan is not valid JSON`.

## 5. Verification (all executed; see TEST_RESULTS.md for raw logs)

- **179 tests** (150 from Stage 0.2 + 29 new: 28 in `test_strict_json.py`, 1 in `test_plugins.py`). The full suite passed 3
  consecutive times on each of CPython 3.9.25, 3.10.20, 3.11.18, 3.12.3 and
  3.13.18 (Linux x86_64).
- Strict JSON regression module run separately on each interpreter: 28/28.
- `compileall` passed on each interpreter.
- CLI smoke tests: 16 per interpreter, 80 total, all passed. They include
  JSON validity with NaN/Infinity rejected, and an installed plugin returning
  non-JSON data (exit 3, valid JSON, no traceback, `agent_contract`).
- Unprivileged run (`nobody`, CPython 3.13.18): 179 run, 0 skipped, OK.
- `-X dev -W error` (CPython 3.13.18): OK.
- **The new tests detect the defect:** the 7 CLI-level tests in
  `PluginStrictJsonTest`, run against the unmodified Stage 0.2 code, gave
  5 failing tests (16 failing sub-cases and 6 errors, including `RuntimeError:
  __str__ exploded`). The 2 that passed check that valid output is unchanged,
  which is expected. The 21 unit tests depend on the new module and can't
  run against Stage 0.2.

Not tested: Windows, macOS, PyPy, CPython 3.14, non-x86_64.

## 6. Unresolved issues

The Stage 0.2 list (STAGE_0_2_REPORT.md §6) is unchanged. In particular,
trusted plugins still run in-process with full permissions. Strict JSON
validation guarantees well-formed output and controlled failures; it doesn't
sandbox plugin code. A trusted plugin can still do anything during `run()`
itself.

New, minor:

1. An agent that mutates validated data from a background thread *while* it
   is being serialized could race the final check. This is not reachable by
   built-in agents. A trusted plugin with threads can already do worse.
2. The 4096-bit integer cap is stricter than JSON itself requires. It was
   chosen to stay below Python's 4300-digit int-to-str limit on every
   supported version.
