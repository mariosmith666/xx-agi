# F-1 remediation report: a thread-aware write meter

**Status: IMPLEMENTED and TESTED. VERIFICATION PENDING** (no independent
review).
- **F-1 is not closed by this report.** Closing it is the project owner's
  decision, after independent review.
- **Still sampled, not a quota.** The write limit remains a sampled
  meter (§6).

| Item | Value |
|---|---|
| Branch | `security-f1-thread-aware-meter` |
| Base | `security-f5-remediation` at `d1bf01e` (draft PR #7's exact head, which this branch does not modify) |
| Author | Claude; measured on one machine; nothing independently verified |
| Finding | F-1, from a separate-context second review of PR #7 by the same AI system (not independent): `xx-agi-f5-review/AI_SECOND_REVIEW.md`, outside the repository |

## 1. Original vulnerability

The write limit (`isolation._WriteMeter`) adds to the size of the
writable directories every deleted file the worker still holds:
- by descriptor, read from `/proc/<pid>/fd`;
- by memory mapping, read from `/proc/<pid>/maps`.

**The bypass:** a worker whose main thread exits with a plain thread exit
(`SYS_exit`, not `exit_group`) keeps running in its other threads. From
then on, files those threads hold, by descriptor or by mapping, were
invisible to the meter.

**Reproduced in the real sandbox** on `d1bf01e`, as root and as `nobody`,
through `xx run`. A plugin held 8 × 60 MiB deleted files in a second
thread after its main thread exited:
- **480 MiB** was held against the 256 MiB limit;
- the worker ended only at the 12 s timeout.

A control run, with the main thread kept alive, was killed by the meter in
0.8 s.

**F-2 (same root cause):** a thread created without `CLONE_FILES` has its
own descriptor table. That table is visible only under
`/proc/<pid>/task/<tid>/fd`. The sandbox allows such a thread: it only
requires `CLONE_THREAD`, with no namespace flags.

## 2. Root cause

`/proc/<pid>/fd` and `/proc/<pid>/maps` describe the **thread-group
leader** (the main thread), not the process.

| Situation | What the old meter saw |
|---|---|
| Leader has exited (a zombie until the whole group exits) | Its `mm` and `files` are released: `maps` is empty, and `fd` is empty for root |
| Same, non-root parent | `fd` is unreadable (EACCES): the leader is no longer dumpable |
| Any read error | Excused if `_exiting(pid)` returned true |

`_exiting(pid)` tested only the leader's state and address-space size. It
therefore called a running multi-threaded process "exiting", which turned
the non-root error into a silent zero as well.

## 3. Code changes (`src/xxagi/isolation.py`)

1. **`_nameless(pid)` lists every task in `/proc/<pid>/task`:**
   - **Descriptor tables:** each task's `task/<tid>/fd` is read, so
     separate tables (F-2) are seen. Each file is counted once across all
     tables, by (device, inode).
   - **Memory map:** read from the first task that still has an address
     space. All tasks share one, because the sandbox allows only
     `CLONE_THREAD`, which implies `CLONE_VM`.
   - **`map_files`:** stat'ed through `/proc/<tid>/map_files`, checked
     against the expected inode as before. A reused thread ID can't make
     another file count.
2. **Per-task state, `_task_state`,** read from `task/<tid>/stat`:

   | State | Meaning |
   |---|---|
   | `gone` | No such task |
   | `dead` | Zombie or dead: holds neither files nor memory |
   | `released` | Alive, but its address space is gone: it is in `do_exit` |
   | `live` | Running |
   | `unknown` | Can't be read or parsed |

3. **Read errors fail closed:**
   - An error reading a task's table or memory map is excused **only** if
     that task's own state is then `gone`, `dead` or `released`.
   - `unknown` is treated like `live`.
   - An empty memory map from a task that is still `live` fails the run.
   - Whatever can be read is always counted, including the table of a
     task that is `released`.
   - Failing to list the tasks fails the run.
4. **Thread cap:** more than `MAX_WORKER_THREADS` (256) tasks fails the
   run. This bounds the cost of a sample, at most 256 tables × 64
   descriptors (`RLIMIT_NOFILE`).
5. **Retained interface:** `_deleted_mappings(pid, seen)` is kept for
   single-process callers and tests. It no longer excuses errors itself;
   the parsing moved to `_charge_mappings`.
6. **Removed:** `_exiting`, the leader-only test.

**Unchanged:**
- the directory walk;
- the conservative 65 MiB charge for unmeasurable mapped files;
- the seccomp denials of the F5 remediation;
- the sampling schedule.

## 4. Tests

**New file:** `tests/test_f1_thread_meter.py`, 28 tests. It is added to
the security gate (`EXPECTED_TESTS` 197 → 225) and to the release check's
per-module runs.

| Class | Kind | What it shows |
|---|---|---|
| `F1AccountingTest` (16) | **Simulation**: `/proc` replaced by fixtures | Leader zombie with another task holding by descriptor or mapping; separate tables summed, each file once; descriptor and mapping of one file once; unreadable table of a running task fails closed (EACCES, EIO); `unknown` fails closed and still reads mappings; read errors excused only for `dead`/`released`/`gone`; a `released` task's readable table still counted; memory map taken from the next task when the first loses it; empty map of a running task fails closed; all tasks finished → 0; task list unreadable fails closed, vanished → 0; 257 threads refused, 256 measured; `stat` parsing (including `)` in a name, zombie, released, short or garbled lines, ENOENT/ESRCH/EACCES) |
| `F1LiveMeterTest` (7) | **Real kernel**, plain processes (no sandbox) | Main thread exits, a thread holds by descriptor; same by mapping; six threads hold different files (main alive and exited); files open only in a `clone`d thread's own table (main alive and exited), measured exactly; a shared table counted once; 300 MiB held after the main thread exits raises "write limit exceeded"; zombie and reaped process measure 0 |
| `F1LivePluginTest` (3) | **Real kernel**, sandboxed plugin workers through the CLI | Seven retention modes, each caught with "write limit exceeded" in under 15 s, never by the timeout, with temp storage and working directory removed; within-budget threads allowed; threads ending during shutdown (five runs) give no false positive |
| `F1LiveRunnerTest` (2) | **Real kernel**, sandboxed test runner | Four main-thread-exit modes give `resource_limit` with cleanup `removed`; two runner workers caught and cleaned up at the same time |

**Retention modes:** in the `*-exitmain` modes the main thread exits
**before** any file is created. Nothing is ever held by the leader, so
these reproduce F-1 exactly rather than racing it.

| Mode | How the files are held |
|---|---|
| `exitmain-fd` | A second thread, by descriptor |
| `exitmain-map` | A second thread, by private mapping |
| `multi-exitmain` | One file per thread, alternating descriptor and mapping |
| `separate-exitmain` | Open only in a raw `clone` thread (no `CLONE_FILES`, running libc `pause()`) |
| `writer-exitmain` | Named files written after the main thread exits |

**Existing tests adapted, not weakened:** three tests in
`tests/test_f5_remediation.py` (`test_exhaustion`,
`test_unreadable_descriptor_charged`, `test_closed_descriptor_skipped`)
simulated the old single-thread `/proc` layout. Their fixtures now present
one live task; their assertions are unchanged.

**Test hygiene (known gap from PR #7, fixed here):**
`test_cleanup_failure_after_kill_reported` deliberately makes cleanup
fail. It removed the directories it leaves behind only after its
assertions passed, so a failing run (for example under a mutant) left
`/tmp/xxagi-testrun-*` behind. Three were found after this branch's
mutation runs, all from that test. It now removes them in a `finally`
block. Its assertions are unchanged.

**The new tests fail on the old code.** With the unfixed `d1bf01e` tree
and the new test file, 13 failures and 4 errors in the live classes:
- every main-thread-exit mode was missed through the CLI and through the
  test runner;
- the separate-table measurements were wrong.

**Mutation check:** `scripts/f1_mutation_check.py` has 10 mutants, each
undoing one control. Two of them restore the `d1bf01e` behaviour (main
thread only; memory map through the leader). The others:
- excuse any read error;
- skip `unknown` for mappings;
- accept an empty memory map;
- remove the thread cap;
- treat an unlistable task directory as exited;
- skip the tables of exiting threads;
- read an unreadable state as finished;
- ignore a released address space.

## 5. Reproduction and measurements

**Command** (repository root, 12 s worker timeout):

```bash
python3 scripts/f1_reproduce.py MODE COUNT MIB
```

"Attempted" is what the payload tries to hold. Before the fix, the earlier
confirmation measured 480 MiB actually retained (free-space drop inside
the worker).

| Mode | Attempted | Before (`d1bf01e`), root | Before, `nobody` | After, root | After, `nobody` |
|---|---|---|---|---|---|
| `exitmain-fd` | 480 MiB | **unseen**, timeout 12.3 s | **unseen**, 12.3 s | caught 0.82 s | caught 0.96 s |
| `exitmain-map` | 480 MiB | **unseen**, 12.3 s | **unseen**, 12.3 s | caught 0.92 s | caught 0.90 s |
| `multi-exitmain` | 400 MiB | **unseen**, 12.3 s | **unseen**, 12.2 s | caught 0.79 s | caught 0.89 s |
| `separate-exitmain` | 300 MiB | caught 0.65 s * | caught 0.50 s * | caught 0.57 s | caught 0.63 s |
| `separate` (main alive) | 300 MiB | **unseen**, 12.3 s * | **unseen**, 12.3 s * | caught 0.67 s | caught 0.63 s |
| `multi` (main alive) | 300 MiB | caught 0.60 s | caught 0.58 s | caught 0.53 s | caught 0.48 s |
| `writer-exitmain` (named files) | 300 MiB | caught 0.79 s | caught 0.85 s | caught 0.93 s | caught 0.83 s |

\* **Timing-dependent before the fix.** In the separate-table modes the
files pass through the leader's table while they are filled and handed to
the other thread. The old meter caught them only when a sample fell in
that window. After the fix they are caught however the samples fall,
including in the in-process test, which holds them only in the other
table.

**Original F-1 probe** (`xx-agi-f5-review/f1_real_sandbox_probe.py`,
8 × 60 MiB):

| Run | Before | After |
|---|---|---|
| map, root | timeout 12.3 s | killed 0.9 s |
| map, `nobody` | timeout 12.3 s | killed 1.0 s |
| fd, root | timeout 12.3 s | killed 0.9 s |
| fd, `nobody` | timeout 12.3 s | killed 0.9 s |
| Control | killed 0.8 s | killed 1.0–1.2 s |

## 6. Residual limitations

1. **Sampled, not a quota.** A fast writer overshoots between samples, as
   before. Retention is now seen at the next sample whatever thread holds
   it. Between samples, a thread can still create and release files
   unseen.
2. **What `/proc` can't show is not measured.** The F5 remediation denies
   the holders `/proc` doesn't show (descriptors in flight, Landlock).
   F-1 adds none. Not probed live (the second review's F-5, argued only):
   - `copy_file_range`, `splice`/`vmsplice`/`tee`, AIO;
   - `name_to_handle_at`/`open_by_handle_at`, `fanotify_init`,
     `userfaultfd`;
   - `linkat`, `renameat2`, `setxattr`.
3. **Thread cap.** A worker with more than 256 threads fails with a
   write-limit error, even if it holds nothing. In practice `RLIMIT_AS`
   (default 512 MiB) stops Python threads earlier: 30 threads failed to
   start in testing; 8 worked. A worker that shrinks its thread stacks
   could reach the cap.
4. **Cost per sample** grows with threads × descriptors: at most 256 × 64
   `stat` calls. The sample interval stretches to twice the measuring
   time when that exceeds 20 ms, so a worker with many threads is sampled
   less often.
5. **Unreadable descriptors** are charged 65 MiB in each table where they
   appear. With shared tables that over-counts, the safe direction. No
   such case is known on Linux for a readable table.
6. **A released task's own table:** a task in `do_exit` whose table can't
   be read is excused. The kernel closes that table immediately after
   releasing the address space, and the task can't run user code any
   more.
7. **Platform:** Linux `/proc` semantics, tested on 6.18 x86_64 only. The
   meter's assumption that all tasks share one address space rests on the
   seccomp `clone` rule (`CLONE_THREAD` required), which exists only on
   x86_64. Without seccomp (`--best-effort`, other architectures) new
   processes are stopped only by `RLIMIT_NPROC=0` (not for root), and a
   worker's children were never measured.
8. **tmpfs containment is separate.** The experimental branch
   `experimental-tmpfs-containment` gives a kernel-enforced bound for
   temp storage. Its test 14 shows it holds against F-1 independently of
   the meter. It is **not** part of this change.

| | Sampled meter (this branch) | tmpfs containment (experiment) |
|---|---|---|
| Enforcement | Samples, then kills | The kernel refuses each write |
| Overshoot | Up to the next sample | None |
| Coverage | Temp storage and `write_output` | Temp storage only |
| Depends on | `/proc` visibility of every holder | User namespaces, and seccomp denying `unshare` |

## 7. Supported and tested environments

| Item | Value |
|---|---|
| Kernel | Linux 6.18.44 x86_64 |
| Landlock | ABI 7 |
| `/tmp` | ext4 |
| Root | CPython 3.9.25, 3.10.20, 3.11.18, 3.12.3, 3.13.18 |
| `nobody` | 3.11, 3.12, 3.13 (3.9 and 3.10 are installed under `/root`, which `nobody` can't use) |

Supported scope is unchanged: Linux x86_64 with Landlock ABI ≥ 4 and
seccomp for enforcement.

## 8. Verification

All runs: 2026-12-24, this machine. Final code unless noted.

| Check | Context | Result |
|---|---|---|
| Release check (`scripts/release_check.sh`) | root, CPython 3.9–3.13 | **PASS.** Each interpreter: 3 full-suite runs × 519 tests, OK with 1 skip (the root-only skip that already existed); every per-module run OK, including `test_f1_thread_meter` (28) and `test_f5_remediation` (29); smoke tests OK |
| Security gate (`security_verify.py run`) | root, 3.12 and 3.13 | **225/225** ran and passed, 0 skipped |
| Security gate | `nobody` (`--context unprivileged`), 3.12 and 3.13 | **225/225** ran and passed, 0 skipped |
| Full suite | `nobody`, 3.11 and 3.12 | 519 tests, OK |
| Full suite | `nobody`, 3.13 | First run: **1 failure, not identified** (only the summary line was logged). Re-runs: 5 further runs, each 519 tests OK. The failure did not recur, and is reported here rather than dismissed: possibly one of the timing-bounded live tests (< 15 s) under the load of the preceding runs, but that is not established |
| F-1 mutation check (`f1_mutation_check.py`) | root and `nobody` | Control passes; **10/10 mutants killed** |
| F5 mutation check (`f5_mutation_check.py`) | root and `nobody` | Control passes; **12/12 mutants killed** |
| F-1 tests against the unfixed `d1bf01e` | root | 13 failures and 4 errors in the live classes (see §4) |
| Before/after measurements | root and `nobody` | §5 |
| After the test-hygiene fix (§4) | root and `nobody`, 3.12 | Gate 225/225 in both contexts; F5 mutation check passed in both; no `/tmp/xxagi-testrun-*` or `xxagi-worker-*` left |

**Two gate failures found and fixed on the way, both as `nobody`,
before the final runs:**
1. `test_sandbox_remediation.test_non_dumpable_worker_cannot_hide_open_files`
   (existing test) expects the error text "cannot read the worker's open
   files". The new message had dropped it. The behaviour, failing closed,
   was right. The message was restored to keep that text and add the
   thread ID; the existing test is unchanged.
2. `F1LiveMeterTest.test_separate_descriptor_table` raced: in the
   separate modes the main thread signals readiness and then exits. The
   test now waits up to 5 s for the exit before asserting it.

### Raw measurements (JSON lines, `scripts/f1_reproduce.py`)

```
{"code": "before-d1bf01e", "mode": "exitmain-fd", "euid": 0, "attempted_mib": 480, "exit": 3, "worker_seconds": 12.34, "cli_error": "xx: agent 'probe' timeout: no response within 12 s; worker killed"}
{"code": "before-d1bf01e", "mode": "exitmain-map", "euid": 0, "attempted_mib": 480, "exit": 3, "worker_seconds": 12.3, "cli_error": "xx: agent 'probe' timeout: no response within 12 s; worker killed"}
{"code": "before-d1bf01e", "mode": "multi-exitmain", "euid": 0, "attempted_mib": 400, "exit": 3, "worker_seconds": 12.26, "cli_error": "xx: agent 'probe' timeout: no response within 12 s; worker killed"}
{"code": "before-d1bf01e", "mode": "separate-exitmain", "euid": 0, "attempted_mib": 300, "exit": 3, "worker_seconds": 0.65, "cli_error": "xx: agent 'probe' crash: write limit exceeded: more than 268435456 bytes written in total; worker killed"}
{"code": "before-d1bf01e", "mode": "multi", "euid": 0, "attempted_mib": 300, "exit": 3, "worker_seconds": 0.6, "cli_error": "xx: agent 'probe' crash: write limit exceeded: more than 268435456 bytes written in total; worker killed"}
{"code": "before-d1bf01e", "mode": "separate", "euid": 0, "attempted_mib": 300, "exit": 3, "worker_seconds": 12.32, "cli_error": "xx: agent 'probe' timeout: no response within 12 s; worker killed"}
{"code": "before-d1bf01e", "mode": "writer-exitmain", "euid": 0, "attempted_mib": 300, "exit": 3, "worker_seconds": 0.79, "cli_error": "xx: agent 'probe' crash: write limit exceeded: more than 268435456 bytes written in total; worker killed"}
{"code": "after", "mode": "exitmain-fd", "euid": 0, "attempted_mib": 480, "exit": 3, "worker_seconds": 0.82, "cli_error": "xx: agent 'probe' crash: write limit exceeded: more than 268435456 bytes written in total; worker killed"}
{"code": "after", "mode": "exitmain-map", "euid": 0, "attempted_mib": 480, "exit": 3, "worker_seconds": 0.92, "cli_error": "xx: agent 'probe' crash: write limit exceeded: more than 268435456 bytes written in total; worker killed"}
{"code": "after", "mode": "multi-exitmain", "euid": 0, "attempted_mib": 400, "exit": 3, "worker_seconds": 0.79, "cli_error": "xx: agent 'probe' crash: write limit exceeded: more than 268435456 bytes written in total; worker killed"}
{"code": "after", "mode": "separate-exitmain", "euid": 0, "attempted_mib": 300, "exit": 3, "worker_seconds": 0.57, "cli_error": "xx: agent 'probe' crash: write limit exceeded: more than 268435456 bytes written in total; worker killed"}
{"code": "after", "mode": "multi", "euid": 0, "attempted_mib": 300, "exit": 3, "worker_seconds": 0.53, "cli_error": "xx: agent 'probe' crash: write limit exceeded: more than 268435456 bytes written in total; worker killed"}
{"code": "after", "mode": "separate", "euid": 0, "attempted_mib": 300, "exit": 3, "worker_seconds": 0.67, "cli_error": "xx: agent 'probe' crash: write limit exceeded: more than 268435456 bytes written in total; worker killed"}
{"code": "after", "mode": "writer-exitmain", "euid": 0, "attempted_mib": 300, "exit": 3, "worker_seconds": 0.93, "cli_error": "xx: agent 'probe' crash: write limit exceeded: more than 268435456 bytes written in total; worker killed"}
{"code": "before-d1bf01e", "mode": "exitmain-fd", "euid": 65534, "attempted_mib": 480, "exit": 3, "worker_seconds": 12.3, "cli_error": "xx: agent 'probe' timeout: no response within 12 s; worker killed"}
{"code": "before-d1bf01e", "mode": "exitmain-map", "euid": 65534, "attempted_mib": 480, "exit": 3, "worker_seconds": 12.34, "cli_error": "xx: agent 'probe' timeout: no response within 12 s; worker killed"}
{"code": "before-d1bf01e", "mode": "multi-exitmain", "euid": 65534, "attempted_mib": 400, "exit": 3, "worker_seconds": 12.24, "cli_error": "xx: agent 'probe' timeout: no response within 12 s; worker killed"}
{"code": "before-d1bf01e", "mode": "separate-exitmain", "euid": 65534, "attempted_mib": 300, "exit": 3, "worker_seconds": 0.5, "cli_error": "xx: agent 'probe' crash: write limit exceeded: more than 268435456 bytes written in total; worker killed"}
{"code": "before-d1bf01e", "mode": "multi", "euid": 65534, "attempted_mib": 300, "exit": 3, "worker_seconds": 0.58, "cli_error": "xx: agent 'probe' crash: write limit exceeded: more than 268435456 bytes written in total; worker killed"}
{"code": "before-d1bf01e", "mode": "separate", "euid": 65534, "attempted_mib": 300, "exit": 3, "worker_seconds": 12.34, "cli_error": "xx: agent 'probe' timeout: no response within 12 s; worker killed"}
{"code": "before-d1bf01e", "mode": "writer-exitmain", "euid": 65534, "attempted_mib": 300, "exit": 3, "worker_seconds": 0.85, "cli_error": "xx: agent 'probe' crash: write limit exceeded: more than 268435456 bytes written in total; worker killed"}
{"code": "after", "mode": "exitmain-fd", "euid": 65534, "attempted_mib": 480, "exit": 3, "worker_seconds": 0.96, "cli_error": "xx: agent 'probe' crash: write limit exceeded: more than 268435456 bytes written in total; worker killed"}
{"code": "after", "mode": "exitmain-map", "euid": 65534, "attempted_mib": 480, "exit": 3, "worker_seconds": 0.9, "cli_error": "xx: agent 'probe' crash: write limit exceeded: more than 268435456 bytes written in total; worker killed"}
{"code": "after", "mode": "multi-exitmain", "euid": 65534, "attempted_mib": 400, "exit": 3, "worker_seconds": 0.89, "cli_error": "xx: agent 'probe' crash: write limit exceeded: more than 268435456 bytes written in total; worker killed"}
{"code": "after", "mode": "separate-exitmain", "euid": 65534, "attempted_mib": 300, "exit": 3, "worker_seconds": 0.63, "cli_error": "xx: agent 'probe' crash: write limit exceeded: more than 268435456 bytes written in total; worker killed"}
{"code": "after", "mode": "multi", "euid": 65534, "attempted_mib": 300, "exit": 3, "worker_seconds": 0.48, "cli_error": "xx: agent 'probe' crash: write limit exceeded: more than 268435456 bytes written in total; worker killed"}
{"code": "after", "mode": "separate", "euid": 65534, "attempted_mib": 300, "exit": 3, "worker_seconds": 0.63, "cli_error": "xx: agent 'probe' crash: write limit exceeded: more than 268435456 bytes written in total; worker killed"}
{"code": "after", "mode": "writer-exitmain", "euid": 65534, "attempted_mib": 300, "exit": 3, "worker_seconds": 0.83, "cli_error": "xx: agent 'probe' crash: write limit exceeded: more than 268435456 bytes written in total; worker killed"}
```

## 9. Not done

- **No independent review.** Needed before F-1 or F5 is treated as
  closed.
- **Not merged, not released.** PR #7 and its branch are unchanged.
- **Second-review items F-5** (other system calls, argued only) **not
  probed live.**
- **One unidentified full-suite failure** (`nobody`, 3.13, §8) was not
  reproduced in 5 re-runs.
