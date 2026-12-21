# Stage 0.3.2 Security Final Report (closure)

- **Branch:** `stage-0.3.2-security-verification`, based on
  `stage-0.3.2-security-hardening` at `85efcf7` (PR #4, still a draft and
  unchanged).
- **Earlier records:**
  [STAGE_0_3_2_ASSESSMENT.md](STAGE_0_3_2_ASSESSMENT.md) and
  [STAGE_0_3_2_SECURITY_REMEDIATION_REPORT.md](STAGE_0_3_2_SECURITY_REMEDIATION_REPORT.md).
  The audit of `85efcf7` that found F1–F6 was kept outside the repository,
  so that the audit could not change the branch under review. §2 restates
  what is needed from it.

**Read this first.** The same author (Claude) wrote 0.3.1, 0.3.2, the audit
of `85efcf7`, and this closure. **No part of it is independent
verification.** It is a self-audit. Passing tests show that the specific
behaviours tested are enforced on the tested machine. They do not show
that the sandbox is secure. No separate reviewer was available in this
session, so an independent review is still needed (§8).

## 1. Status

| Gate criterion (programme §4.5) | Status |
|---|---|
| All known material findings assessed | Done: V1–V6 (0.3.2) and F1–F6 (audit of 85efcf7) |
| Confirmed vulnerabilities remediated or accepted by the owner | F1, F2, F3, F4, F6: fixed. F5: reduced; the residual is documented, not accepted by the owner |
| Regression tests cover the fixes | 22 new tests in `tests/test_sandbox_closure.py`; 52 of their checks fail or error on 85efcf7 (§6) |
| Existing security tests intact | Yes: none removed, changed or skipped; all 123 earlier gate tests pass |
| Required security gate passes | `scripts/security_verify.py`: 145/145, 0 skipped, as root and as `nobody` (§6) |
| Unsupported environments documented | §7 and SECURITY_MODEL §6.3 |
| No known critical or high issue unresolved | None known after this closure, **within the tested scope** |
| Security limitations documented | SECURITY_MODEL §6.3, §8 |
| Final code diff reviewed | Self-reviewed (§5); not independently reviewed |

**Gate verdict:** passed within the tested scope, as a self-audit. The
programme allows Stage 0.4 to start on this basis. The gate does not mean
the sandbox is secure.

## 2. Findings of the audit of 85efcf7

The commit was exported with `git archive` and checked blob by blob against
the commit. Probes ran against that copy through the real CLI, or with its
sandbox functions in a forked child. Platform: Linux 6.18.44 x86_64,
Landlock ABI 7, ext4 `/tmp`, CPython 3.9–3.13. The probes ran as root
(without `CAP_SYS_RESOURCE`) and as `nobody`.

| # | Severity | Finding (as reproduced on 85efcf7) | Status now |
|---|---|---|---|
| F1 | High | `prlimit64(victim, RLIMIT_CPU, 1)` from the sandbox made the kernel kill a busy victim of the same user. Seen as root and as `nobody`, with the ruleset at ABI 5 and at ABI 7. A plugin could also lower the CLI's own `RLIMIT_NOFILE` to 3, which broke the write meter. This contradicted "signals to other processes denied on every ABI" | **Closed** (seccomp) |
| F2 | High | A worker that closed stdout and stderr was no longer sampled until it exited: 10,380 MiB in 4 s and 19,920 MiB in 8 s were left in `output_dir`, against the 256 MiB limit | **Closed** (sampling until exit) |
| F3 | Medium | As non-root: `setpriority`, `sched_setaffinity`, `sched_setscheduler(SCHED_IDLE)` and `ioprio_set` on another same-UID process succeeded (as root they failed with EPERM after the capability drop) | **Closed** (seccomp) |
| F4 | Medium | 1,500 nested directories: `shutil.rmtree` raised `RecursionError` on CPython 3.9–3.12 and leaked the temp directory. At 5,000 levels the meter raised `OSError` ENAMETOOLONG on every version. Both were reported as `agent '…' exception` | **Closed** (iterative removal; measuring errors classified) |
| F5 | Low | Raw `mmap(MAP_SHARED)` followed by `close`, `unlink`, then writing the pages: 6 × 60 MiB at the default `--memory-mb 512` and 25 × 60 MiB at 2048 went unseen | **Reduced** (§3.5) |
| F6 | Info | The write-limit check after exit said "worker killed" for a worker that had already exited | **Fixed** |

Also closed, found while fixing F1 and F3:
- System V IPC, POSIX message queues and keyrings. These are shared with
  other processes of the user and not mediated by Landlock. A
  quarantined plugin could have used them to exchange data with, or
  tamper with, other processes of the user.

The audit's non-finding still holds: `user.*` extended attributes are
counted, because ext4 charges them to `st_blocks`.

## 3. Fixes

### 3.1 F1, F3: calls that change another process (`sandbox._seccomp_program`)

Allowed only for the worker itself, otherwise `EACCES`:

| Call | Allowed when |
|---|---|
| `prlimit64`, `sched_setparam`, `sched_setscheduler`, `sched_setaffinity`, `sched_setattr` | arg 0 (pid) is 0 or the worker's PID |
| `setpriority` | `which == PRIO_PROCESS` and `who` is 0 or the worker's PID |
| `ioprio_set` | `which == IOPRIO_WHO_PROCESS` and `who` is 0 or the worker's PID |

Reading another process's limits with `prlimit64` is denied too.

These calls are always denied:
- `ptrace`, `process_vm_readv`, `process_vm_writev`, `kcmp`;
- `migrate_pages`, `move_pages`, `perf_event_open`;
- `process_madvise`, `process_mrelease`;
- System V `shm*`, `sem*`, `msg*`;
- `mq_*`;
- `add_key`, `request_key`, `keyctl`.

**Root cause.** The 0.3.2 filter matched signals by the system calls that
*send* them. A lowered `RLIMIT_CPU` makes the kernel itself send
SIGXCPU/SIGKILL, so no signal call is involved. The fix is a general rule:
calls that act on another process by PID are restricted to the worker's
own PID. A deny list can miss a call. SECURITY_MODEL §6.3 says so, and
names what remains allowed: reading another process's nice value and
affinity.

**Compatibility.**
- `resource.setrlimit` and `resource.prlimit(0, …)` work.
- `os.setpriority(os.PRIO_PROCESS, 0, …)` and `os.sched_setaffinity(0, …)`
  work.
- A thread changing its own settings must use PID 0, not its thread ID.
- `perf_event_open` is denied even for self-profiling.

### 3.2 F2: sampling until the process exits (`isolation.exchange`)

After both pipes reach EOF, the parent no longer makes one blocking
`proc.wait()`. It now loops over `proc.wait(timeout=…)` until the next
sample is due, samples with the live PID, and kills on excess or at the
deadline. The comment on the write limit, SECURITY_MODEL and PLUGINS were
corrected.

### 3.3 F4: deep trees

`isolation._remove_tree` is now iterative and descriptor-relative:
- each step works one directory deep and keeps at most two directory
  descriptors open;
- each directory is made 0700 before it is opened;
- symlinks are unlinked and never followed;
- it returns whether anything is left, and never raises.

Unremovable entries mark their directory as stuck, so the walk always ends.

`_WriteMeter._walk` turns any `OSError` from `stat` into the same
"cannot measure" `crash` as a `scandir` failure. `_WriteMeter.check` turns
any other unexpected exception into a `crash`. A tree deeper than
`PATH_MAX` therefore fails the run as a write-limit failure (exit 3,
`agent_crash`), is removed, and is never reported as a plugin exception.

### 3.4 F6: message

`_WriteMeter.check(None)` (after exit) says "(found after the worker
exited)" instead of "worker killed".

### 3.5 F5: shared mappings of deleted files

`_WriteMeter._deleted_mappings` reads `/proc/<pid>/maps`. It counts shared
(`s`) mappings whose path ends in ` (deleted)`, except anonymous shared
memory (`/dev/zero (deleted)`) and inodes already counted through an open
descriptor.

How much is counted:
- **As root,** the file's allocated size: `stat` on
  `/proc/<pid>/map_files/<range>`.
- **Otherwise,** the mapped length, which bounds what can still be
  written through the mapping.

An unreadable map from a live worker fails the run, as an unreadable fd
table already did.

**Residual risk, why "reduced" and not closed.** A non-root CLI misses
data written to a file *before* it was unlinked, if that data:
- lay outside any mapping, and
- was never seen by a sample while the file still had a name.

Such data is still limited by `RLIMIT_AS` (the mapping) and by sampling
(while the file had a name), and it is freed when the worker exits.

## 4. V1–V6 reassessed

| # | Reassessment against the closure code |
|---|---|
| V1 | Unchanged rules. `ListenTest` (live, with and without `network`) and the policy tests pass. io_uring, i386 and x32 are still denied |
| V2 | The four signal calls are filtered by target. F1 showed an indirect route, now closed (§3.1). `SignalVectorTest` (10 vectors × ABI 5 and real) passes. `CrossProcessTest` adds 12 other-process vectors against busy victims |
| V3 | Unchanged. `NamespaceTest` passes live; `clone3` returns ENOSYS |
| V4 | The width scan was re-read and covers raw 4-byte sequences and escaped surrogates. It is a budget before decoding, not a strict memory limit (no parent `RLIMIT_AS`). The earlier measurements stand |
| V5 | **Was overstated in 0.3.2** (F2, F5). Now sampled until exit, with deleted mappings counted. It is still sampling, not a quota: a fast writer overshoots between samples (§6.3) |
| V6 | The classification was re-read; no undocumented bypass found. `site-packages` stays readable (documented) |

## 5. Code review of the diff (self-review)

Files changed:
- `src/xxagi/sandbox.py`: rules, docstring, enforcement report keys;
- `src/xxagi/isolation.py`: wait loop, meter, `_remove_tree`;
- `tests/test_sandbox_closure.py` (new);
- `scripts/security_verify.py`: modules and `EXPECTED_TESTS` 123 → 145;
- `scripts/release_check.sh`: module list;
- the workflow comment;
- docs.

Points checked:
- **BPF jump offsets** are computed by the existing label resolver, which
  refuses any offset over 255. With TCP allowed, the program is now 106
  instructions; it was 59 before. Without TCP it is 97; it was 50.
- **`self_or_zero_arg1`** uses `who` (arg 1), which the kernel truncates
  to 32 bits, as with every other argument checked.
- **The wait loop** cannot block past the deadline: each `wait` is at
  most the remaining time, and it falls back to the existing timeout
  path.
- **Without a meter** (no writable directories), behaviour is the same as
  before.
- **`_remove_tree`** never follows a symlink: it uses `lstat` and
  `O_NOFOLLOW`, and checks the inode after opening. A directory replaced
  between `stat` and `open` is marked stuck, not followed.
- **The previous `shutil.rmtree` path** remains only as a last resort if
  the new code raises unexpectedly.

## 6. Test evidence

What each kind of evidence shows:
- **Simulated:** `CrossProcessPolicyTest` evaluates the exact installed
  BPF program with an interpreter, without a kernel. It uses its own
  syscall number table, so a wrong entry in `sandbox._NR` fails the test
  instead of being checked against itself.
- **Real kernel, forced ruleset:** `CrossProcessTest` runs the worker's
  sandbox functions in a clean child, with the Landlock ruleset forced to
  ABI 5 and also as offered (ABI 7), against 12 real busy victims. It
  checks each call's errno and that every victim is alive and has the
  same nice value, scheduling policy, affinity and CPU limit afterwards.
  It also checks that the worker can still change its own settings.
- **Real kernel, real CLI:** `ClosureWorkerTest` (6 tests: F2 temp and
  output, F5 counted and control, F4 at 1,500 and 5,000 levels), plus
  `RemoveTreeTest` (4) and `MeterMessageTest` (4).

**Against the unfixed code.** The new module was copied into an export of
85efcf7 and run: 22 tests, 11 failures and 41 errors, counting subtests.
Every finding has at least one failing behavioural test there:
- F1/F3: `CrossProcessTest` (both rulesets);
- F2: both live tests;
- F4: `test_f4_unmeasurable_tree_fails_closed` and the `RemoveTreeTest`
  tests;
- F5: `test_f5_deleted_shared_mappings_counted`;
- F6: `test_after_exit_message`.

`test_f4_deep_tree_removed` passes on 85efcf7 under CPython 3.13, whose
`rmtree` is not recursive. It is a regression test for 3.9–3.12.

**On the closure code** (machine as in §2):

| Run | Result |
|---|---|
| Security gate, root, CPython 3.13.18 | PASSED: 145/145, 0 skipped |
| Security gate, `nobody`, CPython 3.12.3 and 3.13.18 | PASSED: 145/145, 0 skipped (each) |
| Full suite, `nobody`, CPython 3.12.3 and 3.13.18 | 384 tests run, OK, 0 skipped (each, after the test fixes below) |
| `scripts/release_check.sh python3.9 python3.10 python3.11 python3.12 python3.13` (root) | **overall: PASS**. For each of CPython 3.9.25, 3.10.20, 3.11.18, 3.12.3 and 3.13.18: `compileall` ok; the full suite 3 times, each 384 tests OK with 1 skip (the existing `test_fs_security.PermissionTest.test_real_chmod_000`: "root bypasses file permissions"); every security module separately, OK; 28 CLI smoke checks ok (140 in total) |

Two of the new tests failed at first, as `nobody` only. Both were
mistakes in the tests, fixed before the runs above:
- the deep-tree probe also locked its deepest directory, which a non-root
  meter correctly refuses to measure (fail closed, covered by an existing
  test);
- a test fixture locked directories before creating their children.

### 6.3 Overshoot after the F2 fix

`closewrite out 40 60 20` (a worker that closes its pipes, then writes
60 MiB files to `output_dir` as fast as it can), 10 runs as root on CPython
3.13. The MiB left in `output_dir` after the kill were 275, 278, 337, 264,
291, 301, 287, 315, 313 and 287 (maximum 337 MiB). That is in line with
the 343 MiB measured for any fast writer in 0.3.2. Before the fix, the
same worker left 10,380 MiB in 4 s and 19,920 MiB in 8 s. The limit is
still sampled, not a quota.

## 7. Not verified, unsupported

- **Architectures other than x86_64:** no seccomp filter.
  - In `required` mode, plugins are refused.
  - With `--best-effort`, F1, F3, V1–V3 and the IPC rules are open.
- **Kernels with Landlock ABI 4/5:** only simulated, by forcing the
  ruleset to ABI 5 on a 6.18 kernel. No ABI 4/5 kernel was run.
- **Filesystems other than ext4:** not tested (sizes from `st_blocks`).
- **macOS:** untested. Windows: unsupported.
- **`perf_event_open`:** the audit's probe of another PID was
  inconclusive. It is now denied outright, so no conclusion about its
  kernel checks is needed.
- **Calls the deny list doesn't name** (for example on newer kernels):
  allowed, subject to the kernel's checks and Landlock.
- **No independent review.**

## 8. Remaining work for this stage

1. An independent security review by someone other than the author.
2. A decision by the owner on F5's residual risk (§3.5): accept it, or
   require a filesystem quota (which needs a deployment with project
   quotas or a size-limited mount).
3. Review and merge decisions on PRs #2, #3, #4 and the closure PR. None
   has been merged.
