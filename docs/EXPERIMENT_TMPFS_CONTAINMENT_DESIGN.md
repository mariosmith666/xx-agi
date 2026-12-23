# Experiment: size-limited tmpfs containment (design)

**Status: EXPERIMENTAL design.** The prototype was built after this design
was committed (`9e701d9`); results are in
[EXPERIMENT_TMPFS_CONTAINMENT_FINDINGS.md](EXPERIMENT_TMPFS_CONTAINMENT_FINDINGS.md).
Not integrated into the production sandbox, and no production security
guarantee is claimed.

| Item | Value |
|---|---|
| Branch | `experimental-tmpfs-containment`, based on `security-f5-remediation` at `d1bf01e` (draft PR #7, which this branch does not modify) |
| Decision owner | Project owner |
| Author | Claude; nothing here is independently verified |

## 1. Question

Can a real, filesystem-enforced storage boundary complement the sampled
write meter (`isolation._WriteMeter`)?

**The idea:** each worker gets its writable temp storage on a private
tmpfs. The tmpfs is mounted with `size=` and `nr_inodes=` inside a new
user and mount namespace. The kernel then refuses writes beyond the limit
at the moment they happen, not at the next sample.

## 2. Measured on this machine before writing the design

**Setup:**

| Item | Value |
|---|---|
| Kernel | Linux 6.18.44, x86_64 |
| Landlock | ABI 7 |
| `user.max_user_namespaces` | 64266 |
| AppArmor user-namespace restriction | Absent |
| Probe scripts | Scratch only, not committed |
| Limits used | `size=256 MiB`, `nr_inodes=1000` |

**Results** (root and `nobody` unless stated):

| Probe | Result |
|---|---|
| Write 400 MiB | ENOSPC after exactly 256 MiB |
| Create files | ENOSPC after 999 files (the root directory uses one inode) |
| Deleted files kept by private mapping, descriptor, SCM_RIGHTS, Landlock domain | All count against the tmpfs size; the next write gets ENOSPC. The kernel counts a tmpfs inode's pages until it is freed, whatever holds it |
| `fallocate(KEEP_SIZE)` 1 GiB | ENOSPC |
| memfd 300 MiB | **Not limited.** memfd lives on the kernel's internal shmem mount, not on ours |
| Host view while running | Mountpoint empty; the mount is absent from the host's `mountinfo` |
| Parent reads `/proc/<pid>/root/<mountpoint>` | Works for the same UID: exact usage (`statvfs`: 200 MiB used for a 200 MiB held file) |
| SIGKILL the contained process | `Shmem` 16 → 216 → 16 MiB. The kernel freed the tmpfs with the namespace; the mountpoint stayed empty |
| Launcher under the production seccomp filter | `unshare` gets EACCES, launcher exits 70, payload not run |
| Root, identity mapping `0 → 0` | **Weakness.** The contained process keeps every capability in the namespace: `umount` of the tmpfs succeeded (exposing the host directory) and a new 8 GiB tmpfs could be mounted |
| Root mapped to a non-zero ID inside (`1000 → 0`) | Capabilities cleared at `execve` (`CapEff=0`); `umount`, remount and mount get EPERM |
| `nobody` (`65534 → 65534`) | `CapEff=0`; EPERM as above |
| Nested user and mount namespace from inside | **Weakness without seccomp.** Allowed by the kernel. The tmpfs is locked there (`umount` EINVAL), but mounting a fresh 1 GiB tmpfs over the mountpoint succeeded |

## 3. Design

### 3.1 Launcher (trusted, runs before any untrusted code)

`experimental/tmpfs_containment/launcher.py` is started by the parent
instead of the worker:

```
python -I -S -B launcher.py MOUNTPOINT SIZE INODES -- WORKER_ARGV...
```

It validates its arguments:
- `MOUNTPOINT` is absolute, an existing empty directory, not a symlink,
  and owned by the caller;
- the sizes are within fixed bounds.

It then:
1. `unshare(CLONE_NEWUSER | CLONE_NEWNS)`, with the process still single
   threaded.
2. Writes `deny` to `/proc/self/setgroups`, then:
   - `uid_map` = `INSIDE OUTSIDE 1`;
   - `gid_map` likewise.

   `INSIDE` is never 0: it is the caller's UID when that is non-zero,
   else 1000. So the worker is never root in the namespace and loses all
   capabilities at `execve`. The kernel UID (the identity the host sees)
   is unchanged, and so are file permissions.
3. Makes `/` recursively private (`MS_REC|MS_PRIVATE`), so nothing
   propagates back.
4. Mounts tmpfs on `MOUNTPOINT`:
   - flags `nosuid,nodev,noexec`;
   - options `size=SIZE,nr_inodes=INODES,mode=0700,uid=INSIDE,gid=INSIDE`.
5. Sets `PR_SET_NO_NEW_PRIVS`.
6. `execve` of the worker. The worker then applies the unchanged
   production sandbox: rlimits, capability drop, Landlock and seccomp.

**Any failure** gives exit code 70 with a one-line reason on stderr, and
nothing is executed. That is how the launcher fails closed.

### 3.2 Parent side (`experimental/tmpfs_containment/box.py`)

- **`probe()`:** checks whether containment works here. It actually runs
  the launcher on a temporary directory with `/bin/true`, and returns
  (ok, reason).
- **`wrap(argv, mountpoint, size, inodes)`:** the launcher argv.
- **`usage(pid, mountpoint)`:** used bytes and inodes from
  `statvfs("/proc/<pid>/root" + mountpoint)`.

  This is the value the meter would need. The host-side directory walk
  sees an empty directory, so a contained worker's temp storage is
  invisible to today's meter.

### 3.3 How it would complement the meter (not built)

| Writable area | Today | With containment |
|---|---|---|
| Temp storage (`temp_storage`) | Sampled meter | **Hard limit (tmpfs)**, plus the meter reading `usage()` for reporting |
| Test-runner workspace copy | Sampled meter | Could move into the tmpfs: the launcher copies it in before `execve`. Not in this prototype |
| `write_output` (a real directory on disk) | Sampled meter | **Unchanged.** A tmpfs can't stand in for a directory the user keeps |
| memfd, anonymous memory | Meter counts memfd; `RLIMIT_AS` bounds mappings | Unchanged: tmpfs doesn't cover them |

## 4. User-namespace requirements and compatibility

| Environment | Expected behaviour |
|---|---|
| Kernel with unprivileged user namespaces (most distributions; this machine) | Works as root and non-root |
| `user.max_user_namespaces=0` (for example RHEL 7 defaults) | `unshare` ENOSPC: launcher refuses |
| Debian/older kernels with `kernel.unprivileged_userns_clone=0` | EPERM for non-root: refuses |
| Ubuntu 23.10+ with `kernel.apparmor_restrict_unprivileged_userns=1` | `unshare` succeeds, but the namespace has no capabilities, so `mount` gets EPERM: refuses |
| Docker's default seccomp profile, gVisor, some CI sandboxes | `unshare` refused: refuses |
| Already inside a user namespace (containers) | Nesting allowed up to 32 levels, if the outer policy permits |
| Python 3.9–3.13 | `ctypes` calls only; `os.unshare` (3.12+) is not needed |

When containment is unavailable, the choice between refusing to run and
falling back to the meter alone is a policy decision for the owner. The
prototype only reports.

## 5. Failure modes

| Failure | Behaviour |
|---|---|
| Any launcher step fails | Exit 70, reason on stderr, nothing executed |
| tmpfs full | ENOSPC to `write`, `fallocate` and file creation. **SIGBUS** to a process that faults a shared mapping's page into a full tmpfs; that is a crash of the worker, which is acceptable |
| Worker killed (timeout, meter, SIGKILL) | When the last process in the mount namespace exits, the kernel unmounts the tmpfs and frees its pages; nothing for the parent to delete except the empty mountpoint |
| Parent killed | The worker's process group is killed as today. If it survived, its tmpfs would live until it exits, bounded by `size` |
| Memory pressure | tmpfs pages are RAM (or swap): a contained worker can use up to `size` of memory beyond `RLIMIT_AS`, charged to the memory cgroup. Concurrent workers multiply it |

## 6. Privilege-boundary analysis

1. **Capabilities in the namespace.** The creator holds every capability
   in the new namespace until `execve`. With a non-zero inside ID, they
   are cleared at `execve`. With `0 → 0` they are not, and the tmpfs can
   be unmounted (measured). **Mapping root to a non-zero ID is
   required.** The worker's own capability drop is a second layer, not
   the only one.
2. **Nested namespaces.** Contained code that can call `unshare` can
   mount unlimited tmpfs over the mountpoint in a nested namespace
   (measured). The production seccomp filter denies `unshare`, `setns`
   and `clone` with `CLONE_NEW*`. So containment is sound only
   **together with** that filter, and must never be offered with
   `--best-effort` on systems without seccomp.
3. **Kernel attack surface.** Unprivileged user namespaces are a frequent
   precondition for kernel exploits. Here only the trusted launcher
   creates one, and the contained code holds no capabilities in it and
   cannot create another. Still, enabling user namespaces on a host is a
   deployment decision.
4. **Identity.** The kernel UID is unchanged. Files owned by unmapped
   users appear as 65534 inside, but access checks use the real IDs, so
   no file becomes more accessible. `setgroups` is denied, so groups
   can't be dropped to escape a negative group ACL.
5. **Signals, ptrace, /proc.** The parent (same kernel UID, outer
   namespace) can signal the worker and read its `/proc`, as today. The
   worker's access to the parent stays limited by seccomp (signals to
   self only; `ptrace` and `process_vm_*` denied).
6. **Mount propagation.** `/` is made recursively private before the
   tmpfs mount. A namespace owned by a less privileged user namespace
   receives slave copies anyway. The host never sees the mount
   (measured).
7. **Visibility from the host.** Host-side tools don't see the contained
   files. Diagnostics must go through `/proc/<pid>/root`, which exists
   only while the worker lives.

## 7. Prototype scope and tests

**In scope:** the launcher, `box.py`, and tests under
`experimental/tmpfs_containment/`. They are run directly, not by the
production suite, the security gate or the release check. The production
code under `src/` stays byte-identical to `d1bf01e`.

**Tests**, each on the real kernel, as root and as `nobody`, skipped with
a reason where user namespaces are unavailable:
1. `probe()` reports availability.
2. Write limit and inode limit enforced (ENOSPC).
3. Deleted-file holders (descriptor, private and shared mapping,
   SCM_RIGHTS, Landlock with `no_new_privs`) are bounded by `size`.
4. `fallocate(KEEP_SIZE)` is bounded.
5. **Known gap:** memfd is not bounded. The test asserts the gap, so it
   fails if the gap ever closes and the document must change.
6. Host isolation: the mountpoint is empty and the mount is absent from
   the host's `mountinfo`.
7. Parent `usage()` through `/proc/<pid>/root` matches.
8. Cleanup after SIGKILL: shared memory returns, and the mountpoint is
   empty.
9. Capabilities: `CapEff=0` inside; `umount`, remount and mount get
   EPERM. This includes root, with a non-zero inside ID.
10. Weakness demonstration: a nested namespace can mount over the
    mountpoint without seccomp, and is denied under the production
    filter.
11. Fails closed: the launcher under the production seccomp filter exits
    70 and the payload does not run.
12. Argument validation: relative, symlinked, non-empty and foreign
    mountpoints, and out-of-range sizes, are refused.
13. Composition with the real plugin worker, wrapped by the test only:
    - a hostile plugin is stopped at the tmpfs limit by the kernel;
    - the unchanged sampled meter does not see the contained temp
      storage, which demonstrates why `usage()` would be needed.

## 8. Not claimed

- **No production guarantee.** Nothing here protects production runs.
  This is an experiment.
- **Narrow scope:** no protection for `write_output`, memfd or RAM use.
- **Untested environments:** the compatibility table in §4 is expected
  behaviour from kernel documentation, except the first row, which was
  measured here.
