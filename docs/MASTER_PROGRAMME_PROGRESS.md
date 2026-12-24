# Marix XX-AGI Master Programme: progress

A durable record for the programme from Stage 0.3.2 to Stage 0.8. It is
updated at each milestone, so that another session can resume from it.

Status labels: NOT STARTED, IN PROGRESS, IMPLEMENTED, TESTED, VERIFICATION
PENDING, BLOCKED, COMPLETE. "Verified" here always means verified by the
author (Claude), never independently, unless stated otherwise.

## Current position

- **Stage:** 0.4. The engineering foundation (sandboxed test runner,
  Coder, providers, orchestration integration, workflows 1–7) is TESTED,
  and meets the acceptance gate by self-assessment. Status: VERIFICATION
  PENDING (independent review). Model-backed Coder capability is BLOCKED:
  no credentials, and no paid calls authorized. See
  [STAGE_0_4_COMPLETION_REPORT.md](STAGE_0_4_COMPLETION_REPORT.md).
- **Branch:** `stage-0.4-integration`, based on
  `stage-0.3.2-security-verification` (`d10bb15`, draft PR #5). Draft PR #6.
- **F5 remediation:** branch `security-f5-remediation` (on
  `stage-0.4-integration`), a separate security task. IMPLEMENTED and
  TESTED, VERIFICATION PENDING. See
  [STAGE_0_3_2_F5_REMEDIATION_REPORT.md](STAGE_0_3_2_F5_REMEDIATION_REPORT.md).
  A second review found F-1 (threads hide held files), so that change on
  its own is incomplete.
- **F-1 remediation:** branch `security-f1-thread-aware-meter` (on
  `security-f5-remediation`, `d1bf01e`). IMPLEMENTED and TESTED,
  VERIFICATION PENDING. See
  [SECURITY_F1_THREAD_AWARE_METER_REPORT.md](SECURITY_F1_THREAD_AWARE_METER_REPORT.md).
- **Experimental tmpfs containment:** branch
  `experimental-tmpfs-containment`, not integrated, for separate
  evaluation.
- **Exact next action:**
  1. The owner's decisions:
     - F5: an independent review of the remediation, then whether to
       treat F5 as closed and accept the residual (a sampled limit, not
       a quota);
     - credentials and authorization for a real provider;
     - review of PRs #2–#6.
  2. An independent review of Stage 0.4.
  3. Then Stage 0.5. Its request understanding and planning should
     produce the plan format of `orchestration/plan.py` and Coder task
     objects.

## Stage status

| Stage | Status | Report |
|---|---|---|
| 0.3.2 Security verification and closure | TESTED; gate passed within the tested scope; VERIFICATION PENDING (independent review) | [STAGE_0_3_2_SECURITY_FINAL_REPORT.md](STAGE_0_3_2_SECURITY_FINAL_REPORT.md) |
| F5 remediation (security task) | IMPLEMENTED, TESTED; VERIFICATION PENDING | [STAGE_0_3_2_F5_REMEDIATION_REPORT.md](STAGE_0_3_2_F5_REMEDIATION_REPORT.md) |
| 0.4 Integration and architecture | TESTED; gate met (self-assessed); VERIFICATION PENDING. Real-model Coder: BLOCKED (no credentials) | [STAGE_0_4_COMPLETION_REPORT.md](STAGE_0_4_COMPLETION_REPORT.md) |
| 0.5 Intelligence foundations | NOT STARTED | — |
| 0.6 Knowledge and memory | NOT STARTED | — |
| 0.7 ModelLab | NOT STARTED | — |
| 0.8 Product platform | NOT STARTED | — |

## Baseline (recorded before any change)

- **Repository:** `mariosmith666/xx-agi`.
- **Local branch at start:** `stage-0.3.2-security-hardening` @ `85efcf7`.
  The working tree was clean, with no stash and no untracked files.
- **Open PRs:**
  - #2 (0.3);
  - #3 (0.3.1, based on #2);
  - #4 (0.3.2 draft, based on #3).
  None was modified or merged.
- **Releases:** none.
- **Code size:** about 4,300 lines in `src/xxagi`, standard library only,
  no dependencies.
- **What exists:**
  - the Operator CLI (`xx agents|plugins|run|pipe`);
  - built-in agents `researcher` (offline keyword search under `--root`)
    and `analyst` (number statistics);
  - sequential piping;
  - a plugin system with trust records, pinning, quarantine, and an
    isolated worker (Landlock, seccomp, capability drop, rlimits, a
    sampled write limit);
  - the strict JSON layer;
  - 384 tests;
  - CI, and a security gate workflow.
- **What does not exist** (despite the programme's description of earlier
  work):
  - Coder, Critic or engineering agents;
  - request understanding and task decomposition;
  - an answer-verification subsystem;
  - an orchestration engine;
  - memory, model adapters, or a web/API layer.

## Completed

### Stage 0.3.2 closure
- **Audit of 85efcf7:** F1–F6 found and reproduced (report kept outside
  the repository).
- **F1, F3:** seccomp now allows calls that change another process only
  on PID 0 or self; other-process access is denied. System V IPC, POSIX
  message queues and keyrings are denied.
- **F2:** the write meter samples until the worker process exits.
- **F5:** shared mappings of deleted files are counted.
- **F4:** iterative, descriptor-relative tree removal; measuring errors
  are classified as `crash`.
- **F6:** the after-exit message no longer says "worker killed".
- **Tests:** `tests/test_sandbox_closure.py` (22 tests).
  - Security gate: 145/145, 0 skipped, as root and as `nobody`.
  - Release check: PASS on CPython 3.9–3.13.
- **Docs:** SECURITY_MODEL, PLUGINS, ARCHITECTURE and README updated;
  final report written.

### Stage 0.4 (partial)
- **New package `src/xxagi/orchestration`:**
  - plan validation (strict JSON, DAG);
  - a 10-state machine with a transition table;
  - the engine: sequential execution, timeouts, bounded retries,
    cancellation, events, run record;
  - deterministic acceptance checks;
  - an advisory critic;
  - agent contracts.
- **CLI:** `xx orchestrate`, `xx agents --json`.
- **Tests:** `tests/test_orchestration.py` (29 tests), covering workflows
  1, 2, 4 and 6–10, plus a sandboxed plugin run through the engine.
- **Docs:** ORCHESTRATION.md, the Stage 0.4 report, and an example plan.

### Stage 0.4 (completion)
- **Sandboxed test runner** (`src/xxagi/testrunner/`):
  - validated requests;
  - disposable workspace copies;
  - the same worker sandbox as plugins, failing closed;
  - unittest and syntax-check frameworks only;
  - client interface: submit, id, status, result, cancel.
- **Providers** (`src/xxagi/providers.py`):
  - mock and unavailable providers;
  - an Anthropic adapter, unverified.
- **Coder agent** (`agents/coder.py`):
  - validated task and plan;
  - edits to authorized files in a copy;
  - test runner, bounded revision, structured report;
  - patch output.
- **Orchestration:**
  - role permissions enforced before dispatch (`--grant`);
  - engine-stamped messages;
  - change and test acceptance criteria.
- **Tests:**
  - `test_testrunner.py` (23 tests, added to the security gate: 168);
  - `test_coder.py` (26 tests, workflows 1–7).
- **F5 assessment:** a separate document and probe script. The closure
  report is unchanged.

### F5 remediation
- **Write meter:** counts every mapped deleted file, shared or private,
  once per file. Files it can't measure are charged their maximum size
  (65 MiB), and it fails closed on unreadable entries.
- **seccomp** denies:
  - `sendmsg`/`sendmmsg` (descriptor passing);
  - the Landlock calls (domains that hold files);
  - `fallocate` with any mode but 0 (allocation past `RLIMIT_FSIZE`).
- **Tests:** `tests/test_f5_remediation.py` (29 tests, gate now 197), plus
  the mutation check `scripts/f5_mutation_check.py` (12 of 12 mutants
  killed).

## Test results (latest)

| Date | Commit | Run | Result |
|---|---|---|---|
| 2026-12-21 | closure (this branch) | `scripts/release_check.sh` with python3.9 to 3.13 | PASS. 384 tests × 3 runs per interpreter, 1 root-only skip each |
| 2026-12-21 | closure | `security_verify.py run`: root (3.13); `nobody` (3.12, 3.13) | 145/145, 0 skipped |
| 2026-12-21 | 0.4 branch | full suite, root, 3.13 | 413 tests, OK, 1 skip (`test_real_chmod_000`) |
| 2026-12-21 | 0.4 branch | `security_verify.py run`, root | 145/145, 0 skipped |
| 2026-12-21 | 0.4 branch | `scripts/release_check.sh` with python3.9 to 3.13 | PASS. 413 tests × 3 runs per interpreter, 1 root-only skip each; security modules OK; 140 smoke checks ok |

| 2026-12-22 | 0.4 completion (final tree) | `scripts/release_check.sh` with python3.9 to 3.13 | PASS. 462 tests × 3 runs per interpreter, 1 root-only skip each; 9 modules run separately OK; 140 smoke checks ok |
| 2026-12-22 | 0.4 completion (final tree) | `security_verify.py run`: root (3.13); `nobody` (3.12, 3.13) | 168/168, 0 skipped |
| 2026-12-22 | 0.4 completion (final tree) | full suite as `nobody` (3.12, 3.13) | 462 tests OK, 0 skipped |

| 2026-12-22 | F5 remediation (final tree) | `scripts/release_check.sh` with python3.9 to 3.13 | PASS. 491 tests × 3 runs per interpreter, 1 root-only skip each |
| 2026-12-22 | F5 remediation | `security_verify.py run`: root (3.13); `nobody` (3.12, 3.13) | 197/197, 0 skipped |
| 2026-12-22 | F5 remediation | full suite as `nobody` (3.12, 3.13); mutation check (root, `nobody`) | 491 OK, 0 skipped; 12/12 mutants killed |

## Known failures

None.

## Architectural decisions

- **Restrictions by PID in seccomp, not new Landlock rules.** Landlock has
  no rule for `prlimit` or scheduling, and the filter already embeds the
  worker's PID.
- **Deny shared IPC outright.** No plugin use was known, and Landlock
  doesn't mediate it.
- **Keep the write limit sampled.** A real quota needs filesystem project
  quotas or a size-limited mount, which is a deployment decision for the
  owner.
- **0.4: run tasks sequentially.** The registry and the plugin state file
  are not thread-safe.
- **0.4: abandon, don't kill, timed-out built-in attempts.** A Python
  thread can't be killed safely; plugins are still killed by their
  worker.
- **0.4: no Coder until project code can run in a sandbox.** Rule 2.5
  takes precedence over workflow coverage. Resolved: tests run in-process
  in a second worker entry point under the same sandbox, because seccomp
  forbids process creation.
- **0.4: the Coder returns a patch and never writes the project.**
  Applying it is a separate, reviewed step.
- **0.4: no pytest or type checkers in the runner.** They are not in the
  standard library, and running them would widen the sandbox's read set.

## Dependency changes

None. The project is still standard library only.

## Open security items

- An independent review is needed for every stage.
- F5: remediated on `security-f5-remediation` (review pending). The
  remaining risk is that the limit is sampled, plus the conservative
  charge's false positives. Before the remediation, the Stage 0.4
  measurements showed it was larger than the closure report states:
  - 3.6 GiB went unseen as non-root;
  - private mappings are uncounted even as root;
  - it applies to the test runner too.

  See [STAGE_0_3_2_F5_ASSESSMENT.md](STAGE_0_3_2_F5_ASSESSMENT.md).
- Not tested:
  - architectures other than x86_64;
  - real kernels with Landlock ABI 4/5;
  - filesystems other than ext4.
