# F5 remediation report: deleted files and the write limit

> **Correction, 2026-12-24 (F-1 remediation, branch
> `security-f1-thread-aware-meter`).** This report overstates its coverage.
> A second review found F-1: the meter described here reads only the main
> thread's `/proc/<pid>/fd` and `/proc/<pid>/maps`. When the main thread
> exits while another thread keeps running, both are empty, so every
> deleted file held by descriptor or mapping went unseen. 480 MiB was held
> against the 256 MiB limit until the timeout, as root and as `nobody`. A
> thread without `CLONE_FILES` (F-2) hid its descriptors the same way.
> "Closes every tested way" below is true only of the single-threaded
> holders it tested. The text below is left as written; see
> [SECURITY_F1_THREAD_AWARE_METER_REPORT.md](SECURITY_F1_THREAD_AWARE_METER_REPORT.md).

**Status: IMPLEMENTED and TESTED. VERIFICATION PENDING** (no independent
review).

- **This remediation:**
  - closes every tested way to hold disk space outside the write limit's
    sight;
  - charges files it can't measure at their maximum possible size.
- **What it does not provide:** a hard quota. The limit is still sampled
  (§6).
- **F5 is not closed by this report.** Closing it, and accepting the
  remaining risk, are the project owner's decisions.

Other documents:
- **Assessment that preceded this work:**
  [STAGE_0_3_2_F5_ASSESSMENT.md](STAGE_0_3_2_F5_ASSESSMENT.md).
- **Historical 0.3.2 closure report:** unchanged.

Everything below is the author's (Claude's) own work, measured on one
machine. Nothing has been independently verified.

- **Branch:** `security-f5-remediation`, based on `stage-0.4-integration`
  (`73a6c0a`). That base is the current security baseline that contains
  both affected components: the plugin worker and the Stage 0.4 test
  runner.

## 1. Root cause

The write limit (`isolation._WriteMeter`) measures:
- the writable directories;
- the deleted files the worker still references.

A deleted file keeps its blocks for as long as anything references it.
The 0.3.2 meter saw only two kinds of reference, and measured one of them
wrongly:

| Reference | 0.3.2 behaviour | Problem |
|---|---|---|
| Descriptor (`/proc/<pid>/fd`) | Measured exactly | None |
| Shared mapping (`/proc/<pid>/maps`) | Allocated size where `map_files` can be stat'ed (root). Otherwise the **mapped length** | Non-root can't stat another process's `map_files` (it needs `CAP_SYS_ADMIN`). A 4 KiB mapping of a 60 MiB file counted 4 KiB |
| Private mapping | **Not counted** | A private mapping, even a read-only one, keeps the inode and its blocks |
| Descriptor in flight in a socket (`SCM_RIGHTS`) | **Invisible** | Not in the fd table and not mapped |
| Landlock ruleset or domain | **Invisible** | `landlock_add_rule` takes a reference to the inode. After `landlock_restrict_self` the process's domain keeps it, with no descriptor at all |

A separate gap, found during this work: `fallocate(FALLOC_FL_KEEP_SIZE)`
allocates blocks past the end of the file. `RLIMIT_FSIZE` limits only the
file *size*, so a single call allocated 2 GiB on a 0-byte file. That also
broke the "64 MiB per file" bound that conservative accounting needs.

## 2. Reproduction (before the fix)

### Platform and method

| Item | Value |
|---|---|
| Kernel | Linux 6.18.44, x86_64 |
| Landlock | ABI 7 |
| File system | ext4 (`/tmp`) |
| Hardware | 4 CPUs, 16 GiB RAM |
| Python | Root: 3.13. `nobody`: 3.12 |
| Unprivileged user | `nobody`, from a copy owned by it |

**Method:**
- **Tool:** `scripts/f5_reproduce.py MODE COUNT MIB SECONDS`.
- **What it runs:** one real sandboxed plugin worker through the CLI. Its
  holders are those of `tests/test_f5_remediation.py`.
- **"Retained":** free space the file system lost while every name was
  gone. Measured inside the worker, before writing and while holding,
  after `sync`.
- **Raw results:** 44 runs, before and after the fix, in the scratch file
  `measure.jsonl`. It is not committed.
- **Commits:**
  - "before" is `73a6c0a`;
  - "after" is this branch.

### Results before the fix (limit: 256 MiB)

| Scenario | Holder | root | nobody |
|---|---|---|---|
| `shared4k` 10 × 60 MiB | write, map 4 KiB shared, close, unlink | caught (0.46 s) | **600 MiB retained, not caught** |
| `shared4k` 30 × 60 MiB | same | caught | **1,800 MiB retained, not caught** |
| `private4k` 10 × 60 | as above, private read-only mapping | **600 MiB, not caught** | **600 MiB, not caught** |
| `multi` 10 × 60 | shared and private mappings of each file at once | caught | **600 MiB, not caught** |
| `mremap` 10 × 60 | private mapping moved with `mremap` 40 times after unlink | **600 MiB, not caught** | **600 MiB, not caught** |
| `churn` 10 × 60 | as private, with 5 extra files created, mapped, deleted and unmapped around each | **600 MiB, not caught** | **600 MiB, not caught** |
| `fdkeep` 10 × 60 | descriptor kept after unlink | caught | caught |
| `scm` 10 × 60 | descriptor sent over a socketpair, then closed | **600 MiB, not caught** | **600 MiB, not caught** |
| `landlock` 40 × 60 | 4 files per Landlock layer (EXECUTE-only rule), restrict, close, unlink | **2,400 MiB, not caught** | **2,400 MiB, not caught** |
| `fallocate` 1 × 2,048 | one `fallocate(KEEP_SIZE)` call, then private map and unlink | **2,028 MiB, not caught** | **2,044 MiB, not caught** |

**Bounds on what is retained:**
- All of it is freed when the worker exits, and the timeout bounds how
  long it is held.
- Landlock allows 16 layers. With 4 × 60 MiB per layer, that is about
  3.75 GiB.
- The other holders are limited only by the timeout and the disk.

**Cleanup:** after every run, the harness checked that temp storage and
the worker's directory were removed (`F5LivePluginTest.run_mode`).

## 3. Remediation

**1. Conservative accounting** (`isolation._WriteMeter`, one
implementation, used by every worker):
- **What counts:** every deleted file the worker maps, *shared or
  private*. The only exclusion is anonymous shared memory
  (`/dev/zero (deleted)`, which is memory and bounded by `RLIMIT_AS`). A
  file named to look like it (`.../dev/zero (deleted)`) is still charged.
- **How it is measured:**
  - by `stat` on `/proc/<pid>/map_files/<start>-<end>` where that works,
    and only if the result is the same device and inode as the `maps`
    line;
  - otherwise it is charged `file_charge`:
    - the largest file the worker can have filled, `RLIMIT_FSIZE`
      (64 MiB);
    - or the largest regular file already in a writable directory at
      start, if larger (its holes can be filled through a shared mapping);
    - plus 1 MiB of metadata margin.
- **Counted once per file:** each (device, inode) is counted once, across
  all its mappings and descriptors. Files held by a descriptor are
  measured exactly and not charged again through their mappings.
- **Cumulative:** charges add up across files, against the existing
  256 MiB budget.
- **Fail closed:**
  - a `maps` line ending in "(deleted)" that can't be parsed is charged;
  - a descriptor that can't be stat'ed (other than one closed in the
    meantime) is charged;
  - unreadable `/proc` files fail the run, as before.
- **No reset possible:** the meter re-reads the worker's current
  references at every sample.
  - Unmapping or closing really frees the blocks, so it is not a way to
    reset the count.
  - With the hidden holders denied, a reference the meter can't see no
    longer exists among the operations tested.

**2. Closing the invisible holders** (`sandbox._seccomp_program`, shared
by the plugin and test-runner workers):

| Call | New rule | Errno |
|---|---|---|
| `sendmsg`, `sendmmsg` | Denied: no descriptor passing (`SCM_RIGHTS`) | EACCES |
| `landlock_create_ruleset`, `landlock_add_rule`, `landlock_restrict_self` | Denied after the sandbox's own ruleset is in force | EACCES |
| `fallocate` | Only mode 0, which is limited by `RLIMIT_FSIZE`. KEEP_SIZE, PUNCH_HOLE, the range modes and junk are refused | EOPNOTSUPP |

Still allowed: `send`, `sendto`, receiving, `write`, `ftruncate`, `mmap`,
`mremap` and `munmap`.

**Other changes:**
- `sandbox.FILE_SIZE_LIMIT` names the 64 MiB that both sides rely on.
- The `map_files` name is built in the kernel's format (`%lx-%lx`). The
  old code reused the zero-padded `maps` text, which doesn't match for
  addresses below `0x10000000`.

## 4. What is enforced, and how

| Property | Kind |
|---|---|
| 64 MiB per file (`RLIMIT_FSIZE`), now also for allocation (fallocate mode 0 only) | **Hard** (kernel) |
| No descriptor passing, no new Landlock rules | **Hard** (seccomp) |
| Every mapped or held deleted file counted at a sample, at most 65 MiB each when unmeasurable | Checked at every sample |
| 256 MiB total growth | **Sampled, not a quota** |

**What is demonstrated:**
- For every file and mapping operation tested (§5), retained storage is
  visible to the next sample and counted at no less than its real size.
- The worker is killed within 0.5 s, the first sample over the limit.

**What is not demonstrated:**
- **No hard quota:** total writes are still sampled (§6).
- **Unknown holders:** other kernel objects that might hold a file and
  that weren't found or tested (§6).

## 5. Test evidence

### New tests

`tests/test_f5_remediation.py` has 29 tests and is part of the security
gate, which now has 197 tests.

| Class | Kind | What it shows |
|---|---|---|
| `F5SeccompPolicyTest` (5) | BPF program evaluated rule by rule; no kernel | Numbers match the x86_64 table; `sendmsg`/`sendmmsg` and the Landlock calls denied; `fallocate` mode 0 only (10 other modes refused); ordinary I/O allowed. Both network modes |
| `F5AccountingTest` (16) | **Simulation**: `/proc` replaced by fixtures | Private mappings charged; small shared mappings charged in full; one charge per file across mappings; device distinguishes files; no double count with descriptors; exclusions, and a `/dev/zero` look-alike charged; unparseable lines; `map_files` name format; measured when stat-able; mismatched stat not trusted; a large existing file raises the bound; unreadable descriptors charged; exhaustion (3 unmeasurable files fit, 4 don't) |
| `F5LivePluginTest` (5) | **Real kernel**, real plugin workers through the CLI | `shared4k`, `private4k`, `multi`, `mremap`, `churn` and `fdkeep` all caught in temp storage. `shared4k` and `private4k` caught in a `write_output` directory: at most the file being written when killed is left, ≤ 64 MiB. `scm`, `landlock` and `fallocate` refused. Permission difference for small files (below). Within-budget use allowed. Worker directory and temp storage removed after every run |
| `F5LiveRunnerTest` (3) | **Real kernel**, through the sandboxed test runner | The same holders in code under test give `resource_limit` with cleanup `removed`. The hidden holders are refused. A cleanup failure after the kill is reported as `left: …` |

**Permission difference:** four 1 MiB files held by private mappings.
- **Where `map_files` can be stat'ed** (measured at test time, not assumed
  from the UID): they are measured, 4 MiB, and allowed.
- **Elsewhere:** they are charged 4 × 65 MiB and refused.

**Changed test:** `test_sandbox_closure.MeterMessageTest.test_deleted_mapping_parse`.
It asserted the 0.3.2 rule: 0x20 bytes, the mapped length, with private
mappings skipped. It now asserts the stricter rule: two files, each
charged the bound. Its fixture and exclusions are unchanged. No test was
removed or skipped.

### Measured after the fix

Same scenarios as §2:

| Scenario | root | nobody |
|---|---|---|
| `shared4k` 10 and 30, `private4k`, `multi`, `mremap`, `churn`, `fdkeep` | killed in 0.45–0.51 s, "write limit exceeded" | killed in 0.42–0.47 s |
| `scm` | `sendmsg` refused, EACCES | refused |
| `landlock` 40 × 60 | `landlock_create_ruleset` refused, EACCES | refused |
| `fallocate` 2,048 MiB | refused, EOPNOTSUPP | refused |
| `tiny` 4 × 1 MiB | allowed (measured: 4 MiB) | **killed** (charged 260 MiB): the conservative cost |

### Before and after, same tests

The live classes were run on the unfixed commit `73a6c0a` with this test
file:
- **root:** 12 failures (tests and subtests). These are exactly the
  root rows of §2, plus the runner equivalents.
- **nobody:** 18 failures.

On this branch, both pass.

### Mutation check

`scripts/f5_mutation_check.py` reverts or weakens one control per mutant.
It ran as root on 3.13, and as `nobody` on 3.12, with the same result:
- **Control** (unmutated copy): PASS.
- **Mutants:** all **12 killed**:
  1. private mappings skipped;
  2. mapped length charged;
  3. unparseable lines skipped;
  4. double counting with descriptors;
  5. stat trusted without the inode check;
  6. large existing files ignored;
  7. metadata margin removed;
  8. unreadable descriptors skipped;
  9. the `/dev/zero` exclusion matched by suffix;
  10. `sendmsg` allowed;
  11. Landlock calls allowed;
  12. `fallocate` allowed in every mode.

### Regression, gate, matrix

See §8. Results are recorded in
[MASTER_PROGRAMME_PROGRESS.md](MASTER_PROGRAMME_PROGRESS.md).

## 6. Residual limitations

1. **Sampled, not a quota.**
   - Between samples (every 20 ms, or twice the walk time) a worker can
     write what the disk accepts. Up to 343 MiB was measured in 0.3.2.
   - Per call, this is now bounded by 64 MiB per file, since fallocate
     can no longer allocate past `RLIMIT_FSIZE`. The number of files is
     bounded only by the entry limit.
2. **Conservative charge, false positives.**
   - As non-root, a worker that keeps four or more deleted files mapped is
     killed, even if they are tiny.
   - A shared library replaced on disk during a run shows as
     "(deleted)" and is charged as well.
   - memfd files are charged too, although they are memory. The
     assessment suggested skipping them; this was not done, because it
     fails closed.
3. **File-system assumption.**
   - The charge assumes a file allocates no more than its size plus 1 MiB
     of metadata.
   - True on ext4, which is tested. Unverified on copy-on-write (btrfs),
     compressed or network file systems.
   - Where `maps` and `stat` report different device numbers (btrfs
     subvolumes, overlayfs), a measured file is charged the bound. That
     overcounts, which is the safe direction.
4. **Unknown holders.** Tested and found not to retain a deleted file on
   this kernel:
   - inotify watches;
   - fanotify marks (unprivileged, `FAN_REPORT_FID`).

   Not exhaustively analysed: AIO in flight (transient), and anything a
   future kernel adds. A holder not listed here would be a new finding.
5. **Pre-existing files.** Deleting files that were already in a
   `write_output` directory offsets growth, as before. That is net disk
   use, not hidden storage.
6. **Coverage.**
   - One kernel (6.18, Landlock ABI 7), one file system (ext4), x86_64
     only. The seccomp rules exist only on x86_64.
   - Not tested: kernels with Landlock ABI 4/5, or a GitHub-hosted runner
     (the workflow exists but was not run here).
7. **Denied calls.**
   - `sendmsg` and `sendmmsg` are no longer available to plugins or code
     under test. Python's `socket.sendmsg` and `send_fds` fail with
     EACCES. `socket.send`, `sendall` and `sendto` are unaffected.
   - glibc's DNS resolver uses `sendmmsg` over UDP, which was already
     denied.

## 7. Kernel-enforced alternatives (not implemented)

| Option | Status here | Assessment |
|---|---|---|
| Size-limited tmpfs in a user + mount namespace | Works on this machine as `nobody` (`unshare -Urm`, `mount -t tmpfs -o size=4m`: a write stopped at 4 MiB) | A real per-run quota for temp storage and the test-runner copy. It costs RAM (or swap) rather than disk. It needs unprivileged user namespaces, which some distributions restrict (for example Ubuntu's AppArmor policy), and a launch helper that sets up the namespace before the sandbox. It cannot cover a `write_output` directory on the real disk. **Recommended follow-up** |
| Project quotas (ext4/xfs `prjquota`) | Not configured | A hard quota per directory tree. It needs root to set up and the file system mounted with project quotas. Deployment option for services |
| Dedicated fixed-size file system (loop device, separate partition) | Needs root | Hard bound for a service deployment |
| cgroup v2 | — | No controller limits disk space |

## 8. Supported environments and verification runs

Full enforcement needs Linux x86_64, Landlock ABI ≥ 4 and seccomp,
as before.

Verification on the final tree (CPython 3.9.25, 3.10.20, 3.11.18,
3.12.3, 3.13.18):

| Run | Result |
|---|---|
| `scripts/release_check.sh`, 3.9–3.13, root | **PASS**: per interpreter, compileall, 491 tests × 3 runs (OK, 1 skip: `test_real_chmod_000`, root only), 10 security and agent modules separately, 28 smoke checks |
| Security gate, root (3.13) | **197/197 passed, 0 skipped** |
| Security gate, `nobody` (3.12, 3.13) | **197/197 passed, 0 skipped** |
| Full suite, `nobody` (3.12, 3.13) | 491 tests OK, 0 skipped |
| Full suite, root (3.13) | 491 tests OK, 1 skipped (the root-only `chmod 000` test) |
| Mutation check, root (3.13) and `nobody` (3.12) | 12/12 mutants killed; control passes |

**Notes on the runs:**
- **Interpreters as `nobody`:** 3.9 and 3.10 are installed under `/root`,
  so `nobody` can't run them.
- **A comment-only change** to `sandbox.py` came after the release check.
  The gate and the suites above ran after it.
- **The session's machine was replaced** during the work (same kernel
  version, different host build). The gate was re-run as root on the new
  host: 197/197.
- **Every live test** ran on the real kernel. The `F5AccountingTest` and
  `F5SeccompPolicyTest` classes are simulations and BPF evaluation, and
  are not counted as kernel evidence.

## 9. Recommendation

**For the owner:**
- Review this change independently before treating F5 as closed.
- The bypasses reproduced here are caught or refused. However, the limit
  remains a **sampled** control, so "closed" should mean "no known way to
  hide storage from the meter", not "hard quota".

**Containment for anything beyond a single trusted user:**
- run workers with a kernel-enforced quota: tmpfs in a namespace (§7), or
  project quotas or a dedicated file system for services;
- keep the timeout short, since all retained storage is freed when the
  worker exits.

The decision to accept the residual risk in §6 is the project owner's.
