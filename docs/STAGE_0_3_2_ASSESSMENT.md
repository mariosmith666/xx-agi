# Stage 0.3.2 Assessment: Confirmed Findings V1–V6

Written before any 0.3.2 code change. Baseline is Stage 0.3.1 (commit
`ec597f2`), unchanged. Branch: `stage-0.3.2-security-hardening`.

Environment:
- Linux 6.18.44 x86_64, Landlock ABI 7, seccomp available.
- Plugins were run through the real CLI (`xx plugins trust …`, `xx run …`)
  with CPython 3.12.3, as root unless stated otherwise.
- Probes: an `atk` plugin that declares `network` and `temp_storage`, with
  listeners in the parent. The signal probe applies the worker's own
  sandbox functions in a forked child, with the ruleset ABI optionally
  forced to 5.

## Baseline reproduction (all six confirmed)

| # | Probe | Baseline result |
|---|---|---|
| V1 | `socket(); listen(1); accept()` with `network` | allowed: the kernel auto-bound port 49661; the parent connected **into** the worker; the plugin received `b'inbound-from-outside'`. Controls: `bind()`, `connect()` and `sendto(MSG_FASTOPEN)` to an unapproved port were denied |
| V2 | 10 ways of signalling another process, each with its own victim (`sleep 60` in its own session) | **ruleset as ABI 5:** all 10 succeeded and every victim was killed, as root and as `nobody`. **ABI 7:** all blocked by Landlock scoping (`kill` family EPERM; SIGIO set up but not delivered) |
| V3 | `unshare(CLONE_NEWUSER)`, then `unshare(CLONE_NEWNET)` | both allowed |
| V4 | 64 MiB reply: ASCII + one 4-byte character | accepted, peak **537 MB (8.0×)**; with a `\ud83d\ude00` escape: 487 MB (7.3×) |
| V5 | 4 × 64 MiB files in temp storage | all written (256 MiB); no total limit |
| V6 | `PYTHONPATH` entry `/tmp/proj` holding `.env` | plugin read `API_KEY=sk-test-SECRET` |

The ten V2 methods:
- `kill(pid)` and `kill(-pgid)`;
- `tkill`, `tgkill`;
- `rt_sigqueueinfo`, `rt_tgsigqueueinfo`;
- `pidfd_open` + `pidfd_send_signal`;
- `fcntl(F_SETOWN)`, `fcntl(F_SETOWN_EX)` and `ioctl(FIOSETOWN)`, each
  followed by `O_ASYNC` I/O (SIGIO).

Logs are kept with the report (see `STAGE_0_3_2_SECURITY_REMEDIATION_REPORT.md`).

## Code affected

- `sandbox._seccomp_program` / `apply_seccomp`: V1, V2, V3.
- `worker.main`: required-mode check (V2) and new read-only directory
  listing rules (V6).
- `sandbox.apply_landlock`: listing-only rules (V6).
- `registry.Registry._call` / `execute`: read set (V6) and write watch
  (V5).
- `isolation.exchange`: write watch (V5) and reply width budget (V4).
- `isolation._decode_and_parse`: V4.
- Tests: `test_plugin_security.test_cannot_signal_the_cli_process` (skip
  condition only) and a new module for V1–V6.

## Planned changes and compatibility risks

### V1: seccomp returns EACCES for `listen`, `accept` and `accept4`

This applies whether or not `network` is granted. The other routes are
already closed:
- io_uring `ACCEPT`/`LISTEN`: io_uring is denied;
- i386 `socketcall`: other architectures are denied;
- x32: denied.

*Risk:* a plugin can't act as a server. No capability ever promised
that.

### V2: seccomp signal policy, on every ABI

The worker's own PID is known when the filter is built.

| System call | Rule |
|---|---|
| `kill(pid, …)` | allowed only when `pid` is exactly the worker's PID. This denies `0` (own process group), `-1` (everything) and `-pgid` |
| `tgkill(tgid, …)`, `rt_sigqueueinfo(tgid, …)`, `rt_tgsigqueueinfo(tgid, …)` | allowed only when `tgid` is the worker's PID. The kernel then requires the target thread to belong to that group |
| `tkill` | denied: a thread ID can name any thread on the system |
| `pidfd_open`, `pidfd_send_signal`, `pidfd_getfd` | denied |
| `fcntl(F_SETOWN, F_SETOWN_EX, F_SETSIG)` and `ioctl(FIOSETOWN, SIOCSPGRP, TIOCSPGRP)` | denied, so SIGIO/SIGURG can't be directed at another process |

The comparison uses the low 32 bits of the argument, the same `int` the
kernel uses.

The required-mode check gains "signal restriction": either Landlock
scoping (ABI ≥ 6) or this filter.

*Not claimed:* signals the kernel generates itself:
- SIGCHLD to the parent when the worker exits;
- signals to the worker itself (SIGPIPE, SIGXCPU, SIGXFSZ, timers,
  dnotify, leases).

*Risk:* `os.killpg` and `F_SETOWN` stop working inside plugins; signals to
self keep working.

### V3: deny `unshare`, `setns`, and `clone` with any `CLONE_NEW*` flag

The flag mask is `0x7E020000`. `clone3` already returns ENOSYS, so its
flags are never seen. Namespace file descriptors would need `/proc`
(denied by Landlock) or pidfds (denied by V2).

*Risk:* none for normal plugins.

### V4: reply width budget, checked on the raw bytes before decoding

`width` is the most bytes a character can take in memory once decoded:
- **4** if the reply contains a 4-byte UTF-8 sequence or a `\uD800`–`\uDBFF`
  escape;
- **2** if it contains a UTF-8 character above U+00FF or a `\u` escape
  above `00FF`;
- **1** otherwise.

The reply is rejected when `len(raw) × width > 2 × MAX_RESPONSE_BYTES`
(128 MiB).

That bounds the decoded text and the total size of all parsed strings at
128 MiB each. The structural value budget is unchanged.

*Risk:* a reply over 32 MiB that contains any non-BMP character is
rejected. The CLI's own `--json` limit is 16 MiB.

*Not claimed:* a strict memory ceiling. The parent has no `RLIMIT_AS`.
Copies made after parsing (printing, `--json`) are separate.

### V5: total write limit, by sampling in the parent

The parent measures the plugin's writable directories:
- temp storage: everything;
- output directory: growth over a baseline taken at start.

It samples every ≥ 100 ms, adapting to how long a sample takes, and
again after exit. Limits:
- **256 MiB** allocated (`st_blocks`);
- **10,000** new entries.

Over a limit, the worker is killed with `crash` ("write limit exceeded").
An output directory with more than 20,000 entries at start is refused,
because it can't be monitored cheaply.

*Not claimed:* a quota. Between samples a plugin can overshoot by what it
writes in one interval, each file still capped at 64 MiB by
`RLIMIT_FSIZE`.

*Risk:* plugins that write more than 256 MiB fail.

### V6: plugin-readable paths

The worker gets full read access only to:
- the plugin's own root (package directory, or the module file);
- `site-packages` / `dist-packages` entries of the import path;
- `--root` (with `read_root`);
- the runtime allowlist.

Every other import-path entry (`PYTHONPATH` directories, project roots) is
**listing-only** (`READ_DIR`): names are visible and imports can locate
the plugin, but file contents can't be read.

*Risk:*
- a plugin that imports modules living in a non-`site-packages` directory
  (other than its own package) now fails to import them (`init` error);
- a single-module plugin can no longer read files next to it.

Both are documented.

## Post-implementation note

This assessment is kept as written before the changes. The implementation
differs from it in four places; the reasons are in
[STAGE_0_3_2_SECURITY_REMEDIATION_REPORT.md](STAGE_0_3_2_SECURITY_REMEDIATION_REPORT.md):

- **V5 sampling interval:** 20 ms, not ≥ 100 ms. At 100 ms, up to
  604 MiB was written before the kill.
- **V5 also counts open files with no name:** unlinked files, `O_TMPFILE`
  files and memfds. It also fails the run when it can't measure, and the
  cleanup now removes unreadable trees.
- **V6 is not purely listing-only.** Packages and module files inside
  listed directories stay readable. Otherwise `xxagi` itself, loaded from
  a source checkout on `PYTHONPATH`, would not import.
- **The signal test:** besides removing its skip,
  `test_cannot_signal_the_cli_process` now asserts `PermissionError`
  instead of the EPERM message text. The filter answers `EACCES`.
