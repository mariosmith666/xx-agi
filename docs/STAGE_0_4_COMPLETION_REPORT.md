# Stage 0.4 completion report

**Status:**
- **Engineering foundation:** meets the Stage 0.4 acceptance gate (§11),
  by self-assessment. Recorded as **TESTED, VERIFICATION PENDING**,
  because no independent review has taken place.
- **Model-backed Coder:** **BLOCKED**. No credentials were available and
  no paid calls were authorized. The Coder was exercised only with a
  deterministic mock provider, and is **not** described as an operational
  AI coding agent.

Everything here is the author's (Claude's) own work and testing. Nothing
has been independently verified.

- **Branch:** `stage-0.4-integration`, on top of `b345528` (the first
  part of Stage 0.4). Draft PR #6, base `stage-0.3.2-security-verification`.

## 1. What was built

| Area | Modules |
|---|---|
| Sandboxed test runner | New: `testrunner/__init__.py`, `testrunner/request.py`, `testrunner/workspace.py`, `testrunner/worker.py`, `testrunner/runner.py`. Changed: `isolation.py` (`WORKER_MODULES`, `worker=`, `cancel=`) |
| Model providers | New: `providers.py` (mock, unavailable, Anthropic adapter: unverified) |
| Coder agent | New: `agents/coder.py`. Changed: `agents/__init__.py` (registered built-in) |
| Orchestration | New: `orchestration/permissions.py`. Changed: `engine.py` (permission checks, engine-stamped messages, root withheld without `read_root`), `verify.py` (`files_exist`, `files_modified`, `only_files`, `tests_passed`, `original_unchanged`), `states.py` (kind `model` → `model_failure`), `cli.py` (`xx orchestrate --grant`) |
| Gate and release | `scripts/security_verify.py` (adds `test_testrunner`; 168 tests), `scripts/release_check.sh` (runs the new modules separately), the workflow comment |
| F5 | `scripts/f5_residual_probe.py` (measurement only), `docs/STAGE_0_3_2_F5_ASSESSMENT.md` |

Design and behaviour are documented in:
- [STAGE_0_4_SANDBOXED_TEST_RUNNER.md](STAGE_0_4_SANDBOXED_TEST_RUNNER.md);
- [STAGE_0_4_CODER_AGENT.md](STAGE_0_4_CODER_AGENT.md);
- [STAGE_0_4_END_TO_END_WORKFLOWS.md](STAGE_0_4_END_TO_END_WORKFLOWS.md).

## 2. Tests

**New:**
- `tests/test_testrunner.py`: 23 tests, all in the security gate.
- `tests/test_coder.py`: 26 tests (providers, validation, workflows 1–7,
  permissions, messages, criteria).

**Changed:** `test_orchestration.py`, `test_pipeline.py` and
`test_plugins.py`. Only the expected list of built-in agents changed: it
now includes `coder`. No assertion was removed and no test was skipped.

| Run | Interpreter(s) | Result |
|---|---|---|
| Full suite, root | 3.9, 3.10, 3.11, 3.12, 3.13 (release check, 3 runs each) | 462 run, 462 OK, 0 failed, 1 skipped (`test_real_chmod_000`: root bypasses file permissions) |
| Full suite, `nobody` | 3.12, 3.13 | 462 run, 462 OK, 0 failed, 0 skipped |
| Security gate, root | 3.13 | **168/168 passed, 0 skipped** |
| Security gate, `nobody` | 3.12, 3.13 | **168/168 passed, 0 skipped** |
| Release check | 3.9.25, 3.10.20, 3.11.18, 3.12.3, 3.13.18 | **PASS**: compileall, 3 × full suite, 9 modules separately, 28 smoke checks each |

**Running as `nobody` with 3.9 and 3.10:** not possible here. Those
interpreters are installed under `/root`.

**Fairness note:** after the release check, one line in `isolation.py` was
re-wrapped (whitespace only). The gate and the `nobody` suites above were
re-run on the final tree afterwards.

**Mock versus real.**
- *Not* counted as proof of sandbox isolation: tests of the
  Coder/provider logic with a mock.
- What the isolation claims rest on: the test-runner enforcement tests
  (hostile code under test, fail closed, timeout, memory, output,
  cancellation). They use the real kernel and are mocked nowhere.

## 3. End-to-end workflows

All seven pass, as automated tests (details:
[STAGE_0_4_END_TO_END_WORKFLOWS.md](STAGE_0_4_END_TO_END_WORKFLOWS.md)).

| # | Workflow | Result |
|---|---|---|
| 1 | Basic coding | PASS: patch produced; 2 tests run in the sandbox and passed; original unchanged |
| 2 | Failed-test recovery | PASS: failure fed back and corrected. When revisions run out: `failed`, with remaining failures listed |
| 3 | Invalid task | PASS: 17 malformed tasks rejected before execution; model never called |
| 4 | Security boundary | PASS: unauthorized and traversal edits rejected and recorded; hostile test code contained; permission and role violations refused; spoofing has no effect |
| 5 | Timeout | PASS: killed, reported `timeout`, cleaned up, not revised |
| 6 | Full orchestration | PASS: researcher → coder → analyst; 6 verification checks; critic; messages |
| 7 | Provider unavailable | PASS: `dependency_unavailable`, one attempt, no claim. Also shown with the real CLI and no provider configured |

## 4. Acceptance gate (§11)

| # | Criterion | Met | Evidence |
|---|---|---|---|
| 1 | Orchestration core functional | yes | `test_orchestration.py` (29) unchanged apart from the agent list; workflow 6 |
| 2 | Sandboxed test runner implemented | yes | `testrunner/`; §3.10 criteria 1–12 met ([runner doc](STAGE_0_4_SANDBOXED_TEST_RUNNER.md#acceptance-criteria-mission-310)) |
| 3 | Coder agent implemented | yes (with a mock provider) | `agents/coder.py`; `xx agents --json` |
| 4 | Provider abstraction available | yes | `providers.py` |
| 5 | Mock-provider testing complete | yes | `test_coder.py` |
| 6 | Real provider tested if credentials are available | **not applicable**: none available, so BLOCKED | The adapter is untested live; this is stated everywhere it appears |
| 7 | Explicit Coder ↔ test-runner interface | yes | `TestRunnerClient` submit, status, result, cancel |
| 8 | Workspace isolation tested | yes | Hostile tests; symlink and secret exclusions; tree hashes before and after |
| 9 | Resource limits tested | yes | Memory, output, timeout, crash; processes and descriptors by seccomp and rlimit |
| 10 | Timeout and cancellation work | yes | `test_timeout_kills`, `test_client_cancel`, workflow 5 |
| 11 | Cleanup verified | yes | `cleanup == "removed"` in every live run; cleanup failure reported |
| 12 | End-to-end workflows pass | yes | §3 |
| 13 | Existing security tests intact | yes | All 145 earlier gate tests unchanged and passing; gate now 168 |
| 14 | Full regression suite passes | yes | §2 |
| 15 | Release checks pass | yes | 3.9–3.13 PASS |
| 16 | Docs match the implementation | yes, by self-review | Four new documents; ORCHESTRATION, README and progress updated; the first-part report marked as superseded |
| 17 | Final diff reviewed | yes, by the author only | One style fix made. Not independently reviewed |
| 18 | Known limitations documented | yes | §5 |

**Conclusion:**
- The engineering foundation of Stage 0.4 is complete by this gate.
- Full model-backed capability is not: it is BLOCKED on credentials and
  authorization.
- The stage stays VERIFICATION PENDING until an independent review.

## 5. Known limitations and sandbox limits

- **Real model:** no real model was used. Coder quality with a real
  model is unknown.
- **Frameworks:** unittest and a syntax check only. No pytest or type
  checkers.
- **Coder output:** returns a patch, which is not applied automatically.
  Edits are text search-and-replace or create only.
- **Note added by the F5 remediation (branch `security-f5-remediation`):**
  the F5 residual below is remediated for the runner too. Deleted
  mapped files are counted, and the hidden holders are denied. The limit
  is still sampled. See
  [STAGE_0_3_2_F5_REMEDIATION_REPORT.md](STAGE_0_3_2_F5_REMEDIATION_REPORT.md).
  The text below is as written at Stage 0.4 completion.
- **Sampled write limit (not a quota).** Overshoot:
  - between samples, for named files;
  - for unlinked mapped files: **the F5 residual applies to the test
    runner too.**
- **Self-reported results:** code under test runs inside the worker and
  could report false results. `passed` means "reported passing inside the
  sandbox".
- **Built-in agents** run in-process. Permission checks withhold the
  root, but cannot restrain trusted in-process code.
- **Abandoned attempts:** a timed-out built-in attempt (the Coder
  included) is abandoned, not killed. Its own test runs remain bounded by
  the runner's timeout.
- **Platform:** Linux x86_64 only for full enforcement. Tested on one
  kernel (6.18, Landlock ABI 7, ext4).

## 6. F5 assessment

See [STAGE_0_3_2_F5_ASSESSMENT.md](STAGE_0_3_2_F5_ASSESSMENT.md).

**Measured:**

| Case | Result |
|---|---|
| Non-root, unlinked files held by small shared mappings | 600–3,600 MiB went undetected against the 256 MiB limit |
| Private mappings, every privilege level, root included | 600 MiB went undetected |
| 0.3.2 control vector | still caught |

**Conclusions:**
- The closure report's description of the residual understates it.
- That report was **not** edited, and the risk was **not** accepted.
- **Recommendation for the owner:** option B (count unmeasurable deleted
  file mappings at the 64 MiB per-file maximum) as a separate security
  change, and a real quota (option E) for any deployment.

## 7. Remaining blockers and decisions

1. **The owner's decision on F5,** and on correcting the closure report.
2. **Credentials and authorization** for a real provider, to unblock the
   model-backed Coder.
3. **An independent review** of Stage 0.4, and of earlier stages.
4. **Review and merge decisions** on PRs #2–#6. None was merged, and no
   release was published.

Stage 0.5 has not been started.
