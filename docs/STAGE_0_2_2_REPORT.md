# Stage 0.2.2 Report: Strict JSON Resource-Bound Hardening

> **Historical (superseded by 0.2.2.1).** The integer part of the compact size in 0.2.2 was a lower bound that under-counted, so the "compact serialized size" in §2 was not exact for integers. The final serialized-size check was exact. See [STAGE_0_2_2_1_REPORT.md](STAGE_0_2_2_1_REPORT.md).

Version 0.2.2. Branch `claude/stage-0.2.2-json-resource-bounds`. Baseline:
`XX-AGI-Stage-0.2.1-JSON-Hardening.zip` (SHA-256
`824865c254316abe7a2321534aa5f6ad0773b2847b3a71fdd75aaa80b2deb50c`, verified),
extracted into a clean directory and found identical to commit `963a76b`.

Baseline results (clean extract, `scripts/release_check.sh`): 179 tests, 3
consecutive runs, all OK (1 root-only skip) on CPython 3.9.25, 3.10.20,
3.11.18, 3.12.3 and 3.13.18; strict JSON module 28/28 on each.

## 1. Problems found in 0.2.1 (measured before changing anything)

`strictjson.check()` from 0.2.1, CPython 3.13.18, peak allocation measured
with `tracemalloc`:

| Input | 0.2.1 result | Peak allocation | Time* |
|---|---|---|---|
| list of 2,000,000 ints | rejected (node limit) | **278.0 MB** | 13.80 s |
| dict of 1,500,000 entries | rejected (node limit) | **210.3 MB** | 6.11 s |
| one 50 MB string | **accepted** | 50.0 MB | 0.01 s |
| 200,000 × 500-byte strings (100 MB) | **accepted** | 27.4 MB | 1.26 s |
| shared-reference DAG, 2^30 leaf visits | rejected (node limit) | 0.0 MB | 10.65 s |
| `dumps()` of a 3 MB string of NULs | **accepted, 18,000,009 bytes** | n/a | n/a |

\*Times measured under `tracemalloc`. Without it, 0.2.1 took 1.81 s (list)
and 2.12 s (dict).

Causes: each container's children were collected into a Python list before
the node limit was checked, and there was no byte limit anywhere.

## 2. Changes

### `src/xxagi/strictjson.py`

- **`MAX_JSON_BYTES = 16 MiB` (16,777,216)**, one budget enforced at three
  points:
  1. any string or dict key (UTF-8 bytes; a string with more characters
     than the limit is rejected without being encoded);
  2. the compact serialized size of the whole value (UTF-8: strings, keys,
     numbers and separators at every level, shared references once per
     occurrence), checked as the walk goes;
  3. the actual serialized document in `dumps()`.
  Why 16 MiB: see SECURITY_MODEL.md §5. It's a module constant, not a user
  setting, to avoid a new configuration path.
- **Validator rewritten as a lazy walk:** one iterator per open container
  (at most 64), with each value counted as it's reached. No children list
  is built. Preserved: exact-type checks, depth 64, 1,000,000 values,
  4,096-bit ints, finite floats, cycle detection on the current path,
  shared references allowed, still iterative. `check()` now returns the
  compact size (it returned `None` before). It takes an optional
  `max_bytes`.
- A container changing size during the walk raises `StrictJSONError`
  instead of `RuntimeError`.
- **`dumps()`** validates, then serializes in chunks with
  `JSONEncoder.iterencode`, counting bytes (output is ASCII). It stops as
  soon as the limit would be passed and never returns a partial document.
  Its `default()` hook raises instead of converting. Any other exception
  during encoding (possible only if a value changed after validation) is
  turned into `StrictJSONError`. It now also refuses `ensure_ascii=` and
  `check_circular=`, alongside `default=`, `cls=` and `allow_nan=`.
- `clip()` and `MAX_MESSAGE_CHARS = 2000`: agent exception text is clipped
  in `describe_exception()`. Found during review: an exception carrying a
  100,000-character message made the error document grow without bound.

### Other files

| File | Change |
|---|---|
| `src/xxagi/agent.py` | `Result.warnings` longer than `MAX_NODES` is rejected in O(1) before its elements are type-checked |
| `src/xxagi/cli.py` | Size refusals reported as `JSON output rejected: … ; reduce the output (e.g. a lower -o limit) or use text mode` (exit 3, `serialization`). The error document omits oversized steps (`steps: []`, `steps_omitted: <reason>`). The error message has a larger safety-net clip. |
| `src/xxagi/agents/researcher.py` | Data budget of ¾ of `MAX_JSON_BYTES` (12 MiB) on collected hit data. Past it, collection stops with `truncated: true`, the new key `size_capped: true` and a warning. Without this, very long paths combined with 4-byte characters could make a built-in agent fail its own contract (reproduced: 5,289 hits on 40 MB of matching lines). |
| `src/xxagi/__init__.py`, `pyproject.toml` | Version 0.2.2 |
| `tests/test_strict_json_limits.py` | **New**: 42 tests |
| `scripts/release_check.sh` | Runs both strict JSON modules separately; adds a real-limit smoke test (oversized `--json` refused with valid JSON, no partial output, no traceback; same search succeeds in text mode) |
| `README.md`, `docs/ARCHITECTURE.md`, `docs/SECURITY_MODEL.md`, `docs/STAGE_0_2_1_REPORT.md` (historical note), `docs/TEST_RESULTS.md`, this report | Documentation |

No tests were removed or changed. No new dependencies, agents, permissions,
network or shell access. Plugin trust, filesystem rules, the structured
JSON error format and exit codes are unchanged.

## 3. Results after the change

The same inputs, same machine, `tracemalloc`:

| Input | 0.2.2 result | Peak allocation | Time* |
|---|---|---|---|
| list of 2,000,000 ints | rejected (node limit) | **< 0.01 MB** | 6.88 s |
| dict of 1,500,000 entries | rejected (node limit) | **< 0.01 MB** | 5.68 s |
| one 50 MB string | **rejected**, string limit | < 0.01 MB | 0.00 s |
| 200,000 × 500-byte strings | **rejected**, size limit | < 0.01 MB | 0.22 s |
| shared-reference DAG, 2^30 leaf visits | **rejected**, size limit | 0.01 MB | 0.45 s |
| `dumps()` of a 3 MB string of NULs | **rejected**, serialized size | n/a | n/a |

\*Without `tracemalloc`: 0.35 s (list) and 0.67 s (dict), against 1.81 s and
2.12 s in 0.2.1.

Built-in agents at maximum settings, through the real CLI (`-o limit=10000`,
ten 1,000-line files of 300-character lines):

| Text | Text mode | `--json` |
|---|---|---|
| ASCII | exit 0, 3.1 MB | exit 0, 6.97 MB |
| Accented (`é`) | exit 0, 6.1 MB | exit 3 `serialization`; ASCII-escaped document > 16 MiB |
| CJK | exit 0, 9.0 MB | exit 3 `serialization`; compact size > 16 MiB |

Peak RSS of the CLI process was ≤ 49 MB in every case above.

## 4. Behavior changes

- Strings, keys, `Result.data`, `Result.warnings` and `--json` documents over
  16 MiB are refused (previously unlimited). Oversized data is an
  `agent_contract` failure, and an oversized document is a `serialization`
  error. Both exit 3.
- `--json` with very large non-ASCII results can now be refused where 0.2.1
  produced the output (for example, the CJK row above). Text mode is
  unaffected.
- Researcher: new data key `size_capped`, and collection stops at the 12 MiB
  data budget.
- `strictjson.check()` returns an `int` and accepts `max_bytes`;
  `strictjson.dumps()` accepts `max_bytes` and refuses `ensure_ascii=` and
  `check_circular=`.
- The CLI's `serialization` message prefix changed from `output is not
  strict JSON:` to `JSON output rejected:`.
- Agent exception text longer than 2,000 characters is clipped in error
  output.

## 5. Verification (all executed; raw logs in TEST_RESULTS.md)

- **221 tests:** 179 from 0.2.1 plus 42 new.
- **Three consecutive full-suite runs** on each of CPython 3.9.25, 3.10.20,
  3.11.18, 3.12.3 and 3.13.18 (Linux x86_64): all OK. The 1 skip in each
  is the root-only permission test.
- `test_strict_json` (28) and `test_strict_json_limits` (42), run
  separately on each interpreter: all OK.
- `compileall`: OK on each interpreter.
- CLI smoke tests: 21 per interpreter, 105 total, all OK.
- `-X dev -W error` (3.13.18): 221 OK.
- Unprivileged user `nobody` (3.13.18): 221 run, 0 skipped, OK.
- Fresh install from the extracted release ZIP into new virtual
  environments (3.9.25 and 3.13.18): `pip install`, `xx --version`, and the
  release check run from the extracted tree. See TEST_RESULTS.md.
- **The new tests detect the old behavior:** `test_strict_json_limits` run
  against the unmodified 0.2.1 source gave 13 failures and 30 errors. Most
  errors are calls to the new `max_bytes` API. These failed on behavior
  alone: memory for large lists and dicts, an oversized string being
  copied, the exponential shared-reference DAG, CJK `--json` output (0.2.1
  emitted it with exit 0), the unclipped exception message, the oversized
  warnings list, and the container-mutation handling. The tests that check
  preserved behavior (cycles, depth, shared references, large valid
  containers, the largest ASCII Researcher output) passed on both versions.

Not tested: Windows, macOS, PyPy, CPython 3.14, non-x86_64.

## 6. Unresolved issues and limitations

1. **Resource protection is not plugin sandboxing.** A trusted plugin still
   runs in-process with full permissions. It can exhaust memory or CPU
   inside its own `run()` before XX-AGI sees its result. Process isolation
   remains a future requirement.
2. **Concurrent mutation:** a trusted plugin that changes its returned data
   from another thread can race validation and serialization. The size
   change is detected, and type errors during serialization are caught, but
   there's no guarantee against deliberate concurrent mutation by trusted
   code.
3. **ASCII escaping:** non-ASCII-heavy results reach the 16 MiB `--json`
   limit at 3–6 times less text than ASCII results. A UTF-8 output mode
   would reduce this but needs careful stdout handling; not done here.
4. **Serialization memory:** peak is about the limit plus the escaped form of
   the largest single string (up to 6× its UTF-8 size) plus the joined copy.
5. `Result.output` is limited by characters (10,000,000), not UTF-8 bytes,
   and isn't covered by the JSON limit in text mode.
6. The limit is a constant. Callers in Python can pass `max_bytes` to
   `check()`/`dumps()`; there's no CLI option.
7. Everything listed as unresolved in STAGE_0_2_REPORT.md §6 and
   STAGE_0_2_1_REPORT.md §6 still applies.

## 7. Readiness

Ready for independent review. Stage 0.3 hasn't been started.
