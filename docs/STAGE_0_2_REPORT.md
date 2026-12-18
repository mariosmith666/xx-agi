# Stage 0.2 Report: Audit Remediation & Reliability Hardening

> Historical record of the 0.2.0 release. The JSON contract described in §3
> was tightened in 0.2.1. See [STAGE_0_2_1_REPORT.md](STAGE_0_2_1_REPORT.md).

Version 0.2.0. Baseline: Stage 0.1 at `main` commit `791133c`.

## 1. Baseline

Inventory of Stage 0.1: `src/xxagi/{__init__,__main__,agent,cli}.py`,
`src/xxagi/agents/{__init__,researcher,analyst}.py`, `tests/test_cli.py`
(11 tests), `pyproject.toml`, `README.md`, `.gitignore`. Entry points:
the `xx` console script (`xxagi.cli:main`) and `python -m xxagi`.

Baseline test results with the Stage 0.1 code:

| Interpreter | Result |
|---|---|
| CPython 3.9.25 | **FAILED** (1 error: `TypeError: entry_points() got an unexpected keyword argument 'group'`) |
| CPython 3.10.20, 3.11.18, 3.12.3, 3.13.18 | 11 tests, OK |

So Stage 0.1 advertised `requires-python >= 3.9` but didn't run on 3.9.

## 2. Findings: reproduction and resolution

Each finding was reproduced against the Stage 0.1 code before it was fixed.

| # | Finding | Reproduced in Stage 0.1 | Resolution | Regression tests |
|---|---|---|---|---|
| A | Researcher `limit` unvalidated | `limit=-1` and `limit=0` both returned 1 hit with `truncated: true`; `limit=abc` → exit 3 with `invalid literal for int()` | `limit` is an integer 1–10000, default 50. `0`, negatives, >10000 and malformed values → exit 2 with a specific message. The same validation applies to direct Python calls. | `test_researcher.py` (limit, direct-API classes) |
| B | Analyst `top` unvalidated | `top=-1` silently printed no terms, exit 0; unknown keys like `-o tpo=3` silently ignored | `top` is an integer 0–1000, default 10; `0` turns off the term list. Unknown option keys are rejected. | `test_analyst.py` (`AnalystTopTest`) |
| C | Plugin trust | Every installed `xxagi.agents` entry point was imported automatically on every command. A plugin class with an invalid name raised `ValueError` inside the registry, which failed **every** command including built-ins. Plugin exceptions and non-`Result` returns produced tracebacks. | Default-deny trust (`XXAGI_TRUSTED_PLUGINS`), discovery without import, validated interface, name must equal the entry-point name, built-ins can't be overridden, ambiguous names refused, failures contained and reported. Documented that there's no sandbox. | `test_plugins.py` (35), `test_subprocess.py::InstalledPluginTest` |
| D | Python 3.9 compatibility | See §1 | `registry._entry_points()` handles the 3.9 dict, the 3.10/3.11 `SelectableGroups` and the 3.12+ `EntryPoints` shapes. Verified on real 3.9.25–3.13.18 interpreters, including real dist-info discovery. | `EntryPointCompatTest`, `InstalledPluginTest` |
| E | Filesystem traversal | A symlink inside the root pointing to a file outside it was read and printed. A FIFO in the root hung the scan (killed by a 5 s timeout). | Custom walker: symlinks skipped by default; `symlinks=inside` follows only in-root targets with loop detection; regular files only; `O_NOFOLLOW` + `fstat`; Linux post-open check through `/proc/self/fd`; errors recorded and warned. | `test_fs_security.py` (26) |

Further defects found while reproducing the findings and reviewing the code:

| # | Defect (reproduced) | Resolution |
|---|---|---|
| F | A 400-digit number overflowed to `inf`; `statistics` then raised, exit 3, no output | Non-finite numbers skipped and counted; overflowing statistics reported as `null` with a warning; JSON written with `allow_nan=False` |
| G | File contents containing `ESC[31m` were written raw to the terminal | All untrusted text escaped (`sanitize.py`), including bidi overrides and undecodable file-name bytes |
| H | `xx ... \| head` raised `BrokenPipeError`, exit 3 | Quiet exit `141` |
| I | Analyst term regex was ASCII-only: `café` was counted as `caf` | Unicode-aware terms with `casefold()` |
| J | Unbounded stdin read | 10 MB input cap; stdin decoded as UTF-8 with replacement (invalid bytes no longer crash) |
| K | A file swapped for a symlink, or a parent directory swapped, between discovery and open could be followed | `O_NOFOLLOW`; Linux post-open root check |
| L | `sys.exit()` inside a plugin's `run()` or import ended the whole process | Contained and reported as an agent failure |

## 3. Pipeline reliability

- Defined contract (`docs/ARCHITECTURE.md`): `run()` must return a
  `Result` whose `output` is a `str`, `data` is a JSON-serializable `dict`
  without NaN/Infinity, `ok` is a `bool` and `warnings` is a list of `str`.
  Violations are reported as `agent_contract` failures and never passed on.
- Every agent name is resolved and every option validated **before** any
  agent runs.
- Exceptions are classified: `AgentError` → exit 2; any other exception
  (including `SystemExit`) → exit 3 with the agent name and exception type.
  `--debug` prints the traceback.
- Empty output from a middle step stops the pipeline (exit 1) with a message
  naming the next agent.
- With `--json`, errors produce a structured error object with the steps
  completed so far. The success shapes from Stage 0.1 are unchanged apart
  from a new `warnings` key.
- Not added, per scope: parallel execution, retries, scheduling.

## 4. Behavior changes (compatibility notes)

| Stage 0.1 | Stage 0.2 |
|---|---|
| Installed plugins imported automatically | Imported only if listed in `XXAGI_TRUSTED_PLUGINS` |
| Unknown `-o` keys ignored | Rejected (exit 2) |
| Malformed option value → exit 3 | → exit 2 (the one Stage 0.1 test updated for this) |
| Plugins could read any `-o` key | Plugins must declare options in `options` to receive validated values |
| File symlinks followed, even outside the root | Not followed by default; `-o symlinks=inside` follows in-root links only |
| FIFOs and devices opened | Skipped |
| JSON step: `agent, ok, output, data` | Adds `warnings`; errors produce an error object |
| `@register` populated a global registry | `@register` only validates; built-ins listed in `agents.BUILTIN_AGENTS` |
| Researcher `data`: `hits, files_scanned, truncated` | Adds `limit, skipped, errors, errors_total` |

All Stage 0.1 commands (`agents`, `run`, `pipe`), text and JSON modes and
stdin input still work. All 11 Stage 0.1 tests still pass, with two edits to
`tests/test_cli.py`: the malformed-option test now expects exit 2, and the
helper stubs out plugin discovery so installed packages can't affect results.

## 5. Verification summary

Full results: [TEST_RESULTS.md](TEST_RESULTS.md). Final state: 150 tests;
the full suite passed 3 consecutive times on each of CPython 3.9.25, 3.10.20,
3.11.18, 3.12.3 and 3.13.18 (Linux x86_64); `compileall` succeeded; 12 CLI
smoke checks per interpreter passed, including JSON validity. Also run as an
unprivileged user (all 150 tests run, 0 skipped) and with `-X dev -W error`
(no resource or other warnings).

**Not tested:** Windows, macOS, PyPy, CPython 3.14, and non-x86_64
architectures. Windows-specific behavior (junctions, file locking, path case)
is unverified.

## 6. Unresolved issues and technical debt

None of these is a hidden critical issue. All are documented in
`SECURITY_MODEL.md`.

1. **No plugin isolation.** Trusted plugins run in-process with full user
   permissions. Process-level isolation is a future security requirement.
2. **Trust is keyed by entry-point name, not by distribution or hash.**
   Swapping the installed package that provides a trusted name changes
   what runs.
3. **Hard links** inside the root to files outside it are read.
4. **No post-open path check on macOS or Windows.** A directory-swap race
   remains possible there. Untested on those platforms.
5. **No overall scan budget** (file count or time) for very large trees.
6. Researcher text output carries `path:LINE:` prefixes, so `pipe
   researcher,analyst` counts line numbers as numbers. Use `--json` and the
   structured `hits` when this matters.
7. `truncated: true` means "limit reached", not "more matches exist".
8. No Unicode normalization: NFC and NFD forms of the same word count as
   different terms.
9. Escaped file names in JSON are a display form: a name containing a
   literal `\x0a` can't be told apart from one containing a newline.
10. No CI pipeline in the repository yet. Checks run through
    `scripts/release_check.sh`.

## 7. Recommended next milestone (Stage 0.3, not started)

1. CI matrix (Linux, macOS, Windows × CPython 3.9–3.13) running `scripts/release_check.sh`.
2. Trust pinning by distribution name and version (and an optional hash),
   with a config file alongside the environment variable.
3. Out-of-process plugin execution prototype with a JSON request/response
   protocol and OS-level privilege reduction.
4. Researcher scan budget (`max_files`, time limit) and an `exact` option that
   distinguishes "limit reached" from "more matches exist".
5. A structured hand-off between agents (pass `data`, not only text) to
   resolve item 6 above.
