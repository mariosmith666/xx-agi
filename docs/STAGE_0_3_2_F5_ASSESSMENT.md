# F5 technical assessment: deleted-file mappings and the write limit

**Status:** assessment only. This is evidence for the project owner's
decision. It changes no code. It does not edit the Stage 0.3.2 closure
report, and it does not accept the risk on the owner's behalf.

- **Prepared:** during Stage 0.4. The Stage 0.4 development work is kept
  separate from this decision.
- **Code assessed:**
  - Stage 0.3.2 closure (`d10bb15`);
  - Stage 0.4, whose `isolation.py` write meter is unchanged in this
    respect.
- **Author:** Claude. Self-assessment, not independent verification.

## 1. Summary

The closure report (`STAGE_0_3_2_SECURITY_FINAL_REPORT.md` §3.5) calls F5
"reduced". New measurements show that **the residual is larger than that
report describes.** The report needs the owner's attention: per the
mission constraints it has not been changed here.

| Finding | Configuration | Measured (limit 256 MiB) |
|---|---|---|
| R: file filled with `write(2)`, a 4 KiB `MAP_SHARED` mapping kept, fd closed, file unlinked | unprivileged CLI | 600, 1,800 and 3,600 MiB held; **not detected**, exit 0 |
| R | root CLI | detected; worker killed after 0.45 s |
| P: as R, but the mapping is `MAP_PRIVATE` | unprivileged **and root** | 600 MiB held; **not detected**, exit 0 |
| Control: the 0.3.2 closure vector (write through a whole-file shared mapping) | unprivileged and root | detected; worker killed after 0.45 s |

**What the closure report says about the residual:**
- it applies only to a non-root CLI;
- the data is "limited by `RLIMIT_AS` (the mapping)".

**What the measurements show:**
- **Neither statement holds for R or P.** The data lies outside the
  mapping, so `RLIMIT_AS` does not bound it.
- **P works as root too.**

## 2. Root cause

`isolation._WriteMeter` measures growth in the worker's writable
directories (temp storage, the output directory, and in Stage 0.4 the
test-runner workspace copy). It does so by sampling, not by quota.

A file stops being visible to the directory walk once it is unlinked. Its
blocks stay allocated as long as something still references the inode.
The meter covers those references in two ways:

1. **Open descriptors** (`/proc/<pid>/fd`). Each is counted by `st_blocks`
   at any privilege level, so this path is sound.
2. **Mappings** (`/proc/<pid>/maps`, closure fix for F5).
   - Only *shared* (`s`) mappings are considered.
   - Root counts the allocated size, read with `stat` on
     `/proc/<pid>/map_files/<range>`. That file needs `CAP_SYS_ADMIN`, so
     a non-root CLI cannot open it.
   - A non-root CLI therefore counts the *mapped length* instead.

**Two gaps follow:**

- **R.** A process can allocate a whole file and keep only a one-page
  mapping. A non-root meter then counts 4 KiB per file. Each file stays
  named for well under one sample (about 15 ms at the measured rate), so
  at any moment at most one named file, of at most 64 MiB
  (`RLIMIT_FSIZE`), is visible to the walk. The total never crosses the
  limit.
- **P.** Private mappings also keep the inode, and its blocks, alive. The
  meter never considers them, at any privilege level.

## 3. Reproduction

**Script:** `scripts/f5_residual_probe.py`. It is measurement only. It
starts a real sandboxed plugin worker through the harness of
`tests/test_sandbox_closure.py`, with grant `temp_storage` and the default
limits (memory 512 MiB; timeout 60 s in the harness).

**Commands:**

```bash
python3 scripts/f5_residual_probe.py 10 60 2              # R, root
python3 scripts/f5_residual_probe.py 10 60 2 private      # P, root
# unprivileged, from a copy of the tree owned by nobody:
runuser -u nobody -- env HOME=$PWD python3 scripts/f5_residual_probe.py 60 60 2
runuser -u nobody -- env HOME=$PWD python3 scripts/f5_residual_probe.py 6 60 2 control
```

**Environment:** Linux 6.18.44 x86_64, ext4 `/tmp`, Landlock ABI 7,
Python 3.12 (`nobody`) and 3.13 (root).

**Results:** each line is the probe's JSON. Free space is in MiB.

| Variant | User | Files × MiB | Exit | Time | Allocated while held | Free before → while held |
|---|---|---|---|---|---|---|
| R | root | 10 × 60 | 3 | 0.45 s | — | killed: "write limit exceeded: more than 268435456 bytes written in total; worker killed" |
| P | root | 10 × 60 | 0 | 2.52 s | 600 MiB | 60,887 → 60,287 |
| R | nobody | 10 × 60 | 0 | 2.50 s | 600 MiB | 60,888 → 60,287 |
| R | nobody | 30 × 60 | 0 | 3.02 s | 1,800 MiB | 60,876 → 59,087 |
| R | nobody | 60 × 60 | 0 | 3.86 s | 3,600 MiB | 60,887 → 57,279 |
| P | nobody | 10 × 60 | 0 | 2.49 s | 600 MiB | 60,887 → 60,287 |
| control | nobody | 6 × 60 | 3 | 0.45 s | — | killed (as above) |

In every run, the temporary directory was empty and the space was free
again after the worker exited.

## 4. Affected configurations

**Who is affected:**
- **Plugins granted `temp_storage` or `write_output`.** Without a writable
  directory, no file can be created at all (Landlock).
- **The Stage 0.4 sandboxed test runner.** It runs code under test with
  write access to its private workspace copy, so code under test can use
  R or P in the same way.

**Where:**
- **R:** only when the CLI runs without root.
- **P:** at every privilege level.

**What is not affected:**
- Data written to files that remain named, or that are held by an open
  descriptor: sampled and counted.
- The other limits: CPU, memory (`RLIMIT_AS`), file size (64 MiB per
  file), and the wall-clock timeout.

**Bound on the overshoot:**
- **Per file:** 64 MiB (`RLIMIT_FSIZE`).
- **Number of files:** the mapping count (`vm.max_map_count`, 65,530 here)
  and the free disk space.
- **In practice:** the timeout times the disk write rate. Measured: about
  3.7 GiB/s on this host (3,600 MiB in under 1 s of writing).

**Extrapolation (estimate, not measured):** the 60 GiB free here could be
filled well within the default 30 s plugin timeout, or the 600 s test-run
maximum. That would affect other users of the filesystem until the worker
exits.

**Duration:** everything is released when the worker exits, at the
latest at the timeout. It cannot outlive the run.

## 5. Options

| # | Option | Closes | Cost / risk |
|---|---|---|---|
| A | Accept the residual as it is | nothing | Disk exhaustion for up to one timeout. The closure report's wording would need correcting either way |
| B | Count every deleted *file* mapping, shared or private, that the meter can't size, at the per-file maximum of 64 MiB (`RLIMIT_FSIZE`); still use `map_files` where readable. Skip anonymous memory (`/dev/zero`, `/memfd:`) | R and P, both privilege levels | Fails closed: 4 such mappings reach the 256 MiB limit. A plugin that legitimately maps several deleted files is killed (rare). Libraries replaced on disk during a run show as "(deleted)" private mappings: restrict counting to files on the writable directories' device, or to inodes created after the worker started. Small change in `_deleted_mappings`; testable with the probe above |
| C | Withhold Landlock `REMOVE_FILE` in writable directories: files can't be unlinked, so they stay visible to the walk | R and P | Breaks plugins and test code that delete or rename-over temporary files. Behaviour change for every plugin |
| D | Deny file-backed `mmap` in the seccomp filter for plugin workers (allow only `MAP_ANONYMOUS`) | R and P for plugins | Breaks the Python `mmap` module and any code that maps files. Not possible for the interpreter's own loading of libraries (the loader maps before the filter applies, but `dlopen` later doesn't). High compatibility risk |
| E | A real quota: run workers against a size-limited filesystem (tmpfs with `size=`, project quotas, or a loop mount) | All write-limit bypasses, F2's sampling overshoot included | Needs deployment support or privileges the CLI doesn't have. The right long-term answer for a service |

## 6. Residual risk after each option

- **A.** As measured: any amount of disk, released at the timeout.
- **B.** The sampling overshoot that already exists for named files (F2,
  §6.3 of the closure report). One unlinked, mapped file of at most
  64 MiB counted as 64 MiB, so nothing is under-counted.
- **C, D.** Close the vector, at a compatibility cost.
- **E.** Only the quota's own accuracy.

## 7. Recommended decision (for the owner)

1. **Do not accept the residual as described.** The closure report
   understates it. Decide whether to correct §3.5 of that report, or to
   append an erratum that points here. Per the constraints, it has not
   been edited.
2. **Implement option B** as a separate security change, with:
   - its own tests (R and P as live tests, both privilege levels);
   - the gate re-run.

   It is the smallest change that fails closed for both variants without
   breaking well-behaved plugins.
3. **Record option E** as the requirement for any multi-user or service
   deployment (Stage 0.8).

Until the owner decides, the documented guarantee should read:

> The write limit is sampled. Files that are unlinked while still mapped
> are counted only partially (non-root, shared) or not at all (private).

## 8. What this assessment does not claim

- It was not reviewed independently.
- Measurements come from one host and one kernel.
- No attempt was made to exhaust the disk.
