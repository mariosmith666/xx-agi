# Experiment: tmpfs containment, findings

**Status: EXPERIMENTAL prototype, TESTED on one machine. Not integrated
into the production sandbox. No production security guarantee.**
Everything here is the author's (Claude's) own work. Nothing has been
independently verified. The project owner decides what happens next.

- **Design:** [EXPERIMENT_TMPFS_CONTAINMENT_DESIGN.md](EXPERIMENT_TMPFS_CONTAINMENT_DESIGN.md).
- **Code:** `experimental/tmpfs_containment/`:
  - `launcher.py`: the namespace and tmpfs launcher;
  - `box.py`: the parent side;
  - `payload.py`: the test payload;
  - `test_tmpfs_containment.py`: the tests.
- **Branch:** `experimental-tmpfs-containment`, based on `d1bf01e`
  (PR #7's head, which the branch does not modify).
- **Production code untouched:** `src/`, `tests/` and `scripts/` are
  byte-identical to `d1bf01e`. The production suite, the security gate
  and the release check do not run these tests.

## 1. Answer to the question

**Yes, for temp storage, with conditions.** A tmpfs mounted in a private
user and mount namespace gives a storage limit the kernel enforces at the
moment of each write. Every way of keeping deleted files found in F5 is
held to it: descriptors, private and shared mappings, SCM_RIGHTS
descriptors in flight, and Landlock domains. So is
`fallocate(KEEP_SIZE)`. The meter can't do that: it only samples.

**Conditions** (all measured):
1. The process inside must not be UID 0 in the namespace. Otherwise it
   keeps namespace capabilities, can unmount the tmpfs, and writes reach
   the real disk.
2. The contained code must be unable to create namespaces. Otherwise it
   can mount an unbounded tmpfs over the mountpoint. The production
   seccomp filter provides this, so containment must only ever run
   together with it.
3. The meter must read usage through `/proc/<pid>/root`. The host-side
   walk sees an empty directory and is blind to contained storage.

**What it does not cover:**
- `write_output` directories, which are on the real disk;
- memfd, which is RAM on the kernel's internal mount;
- RAM itself: tmpfs pages are memory, up to `size` per worker, outside
  `RLIMIT_AS`.

## 2. Test evidence (real kernel)

### Environment

| Item | Value |
|---|---|
| Kernel | Linux 6.18.44, x86_64 |
| Landlock | ABI 7 |
| `user.max_user_namespaces` | 64266 |
| AppArmor user-namespace restriction | Absent |
| Root | CPython 3.9.25, 3.10.20, 3.11.18, 3.12.3, 3.13.18 |
| `nobody` | 3.11.18, 3.12.3, 3.13.18 (3.9 and 3.10 are installed under `/root`, which `nobody` can't use) |

### Command

```bash
python3 -m unittest discover -s experimental/tmpfs_containment -v
```

**Result:** 14 tests, all OK, 0 skipped, in every configuration above.
After the runs, no `xxagi-tmpfs-*` or `xxagi-worker-*` directories were
left, and `Shmem` was back to its baseline of 17 MB.

| # | Test | Result |
|---|---|---|
| 1 | `probe()` | Available |
| 2 | Write 400 MiB, limit 256 MiB | 256 MiB written, then ENOSPC |
| 2 | Inode limit 100 | 99 files, then ENOSPC |
| 3 | Holders: fd, private map, shared map, SCM_RIGHTS, Landlock domain (each held 50 MiB, names deleted) | 250 MiB still charged to the tmpfs; a further write got at most the remaining 6 MiB, then ENOSPC. The Landlock domain really held its file (`no_new_privs` set by the launcher) |
| 4 | `fallocate(KEEP_SIZE)` 1 GiB | ENOSPC |
| 5 | memfd 300 MiB | **Not limited** (known gap, asserted) |
| 6 | Host view while held | Mountpoint empty; not in the host's `mountinfo` |
| 7 | `box.usage()` through `/proc/<pid>/root` | 200 MiB used = 200 MiB held; size 256 MiB |
| 8 | SIGKILL | `Shmem` back below baseline + 50 MiB; the kernel unmounted and freed the tmpfs; mountpoint empty |
| 9 | Inside: `CapEff`; `umount`, remount, new mount | `CapEff=0`, UID ≠ 0 (root runs as 1000 inside); all EPERM |
| 10 | Nested namespace, no seccomp | **Weakness shown:** `unshare` ok, fresh 1 GiB tmpfs mounted over the mountpoint |
| 10 | Nested namespace under the production seccomp filter | `unshare` EACCES |
| 11 | Launcher under the production seccomp filter | Exit 70, "unshare: Permission denied", payload not run |
| 12 | Bad arguments: relative, symlink, non-empty, missing, foreign owner (root only), sizes, inodes, non-numbers | All refused with exit 70; payload not run |
| 13 | The real plugin worker inside containment (the test wraps the worker's command; production code unchanged) | The hostile plugin's 400 MiB write stopped at the tmpfs limit with ENOSPC; its `temp_dir` was the 256 MiB tmpfs; the worker's own sandbox (Landlock, seccomp, capability drop, `RLIMIT_FSIZE` per file) still applied. **The unchanged meter didn't notice anything:** it watches the host directory, which stayed empty |
| 14 | Review finding F-1: the main thread exits (`SYS_exit`) while another thread holds 8 × 60 MiB deleted files | The meter still sees nothing; the run ends only at the timeout. **The kernel stopped the writes at the tmpfs size** (≤ 256 MiB held, ENOSPC). Without containment, on `d1bf01e`, 480 MiB was held, as root and as `nobody` (§5) |

**Pre-design probes** (scratch scripts, not committed; see design §2):
- With root identity-mapped (`0 → 0`), `umount` and a new 8 GiB mount
  succeeded. The launcher therefore never maps to 0.

## 3. Weaknesses and limitations

1. **Depends on seccomp.** Without the production filter, contained code
   can escape the limit with a nested namespace (test 10). Containment
   must never be offered with `--best-effort` or on architectures without
   the filter.
2. **Meter integration needed.** To report and react, the meter would
   have to:
   - read `statvfs` through `/proc/<pid>/root`;
   - treat a worker that exits before a reading as "freed" (the kernel
     frees the tmpfs with the namespace).

   This was not built.
3. **RAM, not disk.** Each contained worker can pin up to `size` bytes of
   RAM or swap, outside `RLIMIT_AS`. With today's 256 MiB and the test
   runner's 2 concurrent workers, that is up to 512 MiB of extra memory.
   A memory cgroup limit would be the matching control. Not investigated.
4. **memfd and anonymous memory** are outside the tmpfs (test 5).
5. **`write_output`** stays on the real disk under the sampled meter.
6. **The test-runner copy** is not moved into the tmpfs yet. That would
   need the launcher to populate the tmpfs before `execve`.
7. **Compatibility is unverified beyond this machine.** Hosts that
   restrict unprivileged user namespaces make the launcher refuse:
   AppArmor on Ubuntu 23.10+, Debian's sysctl, `max_user_namespaces=0`,
   Docker's default seccomp profile, gVisor. Those rows of design §4 are
   expectations from kernel documentation, not measurements.
8. **Attack surface.** Enabling unprivileged user namespaces on a host is
   a security trade-off of its own. Here only the trusted launcher uses
   them, and contained code can't create more (seccomp), but the
   decision belongs to whoever deploys.
9. **Root runs as UID 1000 inside the namespace.** The kernel UID is still
   0, so files keep root ownership and access checks are unchanged, but
   code that looks up its own user name sees 1000 or nothing.
10. **Single-process, single-kernel test.** Not tested:
    - concurrency;
    - long runs;
    - swap pressure;
    - huge pages (`shmem_enabled`);
    - other architectures or older kernels.

## 4. Recommendation for the owner

- **Promising complement** to the sampled meter for temp storage, and
  later for the test-runner workspace. It turns the F5 class of problems
  into a hard per-worker limit. It is not a replacement for the meter,
  which still covers `write_output`.
- **If pursued, as a separate, reviewed change:**
  1. integrate behind a policy setting (required, best-effort or off),
     only where seccomp is enforced;
  2. read usage through `/proc/<pid>/root` in the meter;
  3. add a memory limit for tmpfs pages;
  4. move the test-runner copy into the tmpfs;
  5. run the gate on hosts with restricted user namespaces, to prove
     fail-closed behaviour there.
- **Independent review first**, of both this experiment and PR #7.
- **No merge, no release.** This branch is an experiment.

## 5. Review finding F-1 (added after the second review)

A separate-context second review of PR #7 by the same AI system (not
independent) reported finding F-1. The meter reads only the main thread's
`/proc/<pid>/maps` and `/proc/<pid>/fd`. Once the main thread exits while
another thread keeps running, both are empty, and `_exiting` excuses
read errors.

**Confirmed here in the real sandbox** on `d1bf01e` (scratch probe, not
committed), as root and as `nobody`:
- a plugin whose main thread exits while a second thread held
  8 × 60 MiB deleted files (mapping or descriptor) kept **480 MiB**,
  against the 256 MiB limit;
- the meter never fired, and the worker was ended only by the timeout
  (12.3 s).

A control run, where the main thread stays alive, was killed by the
meter in 0.8 s.

**Consequences:**
- F5 remediation (PR #7) is incomplete. It must not be called closed.
- The fix belongs on a separate branch: measure every thread under
  `/proc/<pid>/task/*`, and stop treating "main thread exited" as
  "process exiting".
- Test 14 shows the tmpfs boundary holds regardless, because the kernel
  counts pages, not threads. That is evidence for this experiment's
  thesis, not a fix for production, which does not use containment.
