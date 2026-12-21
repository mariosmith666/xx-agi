# Stage 0.3.2 Security Remediation Report

Branch `stage-0.3.2-security-hardening`, based on Stage 0.3.1 (`ec597f2`).
The pre-change record is [STAGE_0_3_2_ASSESSMENT.md](STAGE_0_3_2_ASSESSMENT.md).
Verification logs are in [TEST_RESULTS.md](TEST_RESULTS.md), part A.

**Read this first.** The six findings came from an adversarial review of
0.3.1 by the same author (Claude) who wrote 0.3.1 and this remediation. It
was not an independent audit. Passing tests show that the specific
behaviours tested are now enforced on the tested machine. They do not show
that Stage 0.3.2 is secure. An independent review is still needed.

## 1. Summary

| # | Finding | Status | Enforced by | Regression tests |
|---|---|---|---|---|
| V1 | `listen()` without `bind()` opened an inbound TCP port | **Closed** (Linux x86_64) | seccomp | `ListenTest` (2), `SeccompPolicyTest.test_v1_*` |
| V2 | Signals to other processes on Landlock ABI 4–5 | **Closed** for the 10 tested vectors (Linux x86_64) | seccomp; Landlock scoping on ABI ≥ 6 in addition | `SignalVectorTest`, `SelfSignalTest`, `SeccompPolicyTest.test_v2_*`, `test_cannot_signal_the_cli_process` |
| V3 | Namespace creation and entry | **Closed** (Linux x86_64) | seccomp | `NamespaceTest`, `SeccompPolicyTest.test_v3_*` |
| V4 | 537 MB parent peak for an accepted 64 MiB reply | **Reduced**: budget before decoding; measured, not capped | parent | `ReplyBudgetTest` (4) |
| V5 | No total disk limit | **Reduced**: sampled limit, not a quota | parent | `WriteLimitTest` (11) |
| V6 | Files next to code on the import path readable | **Reduced**: outside `site-packages` and the standard library | Landlock | `ImportReadPathsTest` (2), `ImportPathTest` |

All tests are in the new module `tests/test_sandbox_remediation.py` (31
tests), except the changed `test_cannot_signal_the_cli_process`. The
whole module was run against the 0.3.1 source, as root and as `nobody`:
28 of 31 tests fail there (TEST_RESULTS A.6). The three that pass are two
V5 controls and a V4 guard.

On other architectures, and with `--best-effort` where the seccomp filter
can't be installed, V1–V3 stay open, as the 0.3.1 UDP/UNIX restrictions do.

## 2. V1: `listen()` without `bind()`

**Original behaviour.** Landlock's `BIND_TCP` right is checked in
`bind()`. A TCP socket that calls `listen()` without binding gets a port
chosen by the kernel ("autobind"), and Landlock has no rule for `listen()`.
With `network` granted, the probe plugin listened, the parent found the
new port in `/proc/net/tcp`, connected **into** the worker, and the plugin
received `b'inbound-from-outside'` (port 49661). `bind()`, `connect()` and
`sendto(MSG_FASTOPEN)` to an unapproved port were already denied.

**Fix** (`sandbox._seccomp_program`). `listen`, `accept` and `accept4`
return `EACCES` in every mode, with or without `network`. Other routes to
the same operations were checked:
- io_uring (`IORING_OP_LISTEN`, `IORING_OP_ACCEPT`) is denied entirely;
- the i386 `socketcall` multiplexer is reachable only through the i386 ABI,
  which is denied;
- x32 system calls are denied.

**Regression tests.**
- `ListenTest.test_listen_and_accept_denied_with_network`: a worker with
  `network` and one approved port tries `listen()` without `bind()` and
  `accept()`, and `accept4` on a fresh socket, while a thread in the test
  watches `/proc/net/tcp` for any new listening socket and connects to it.
  It asserts `EACCES` for each call and that no connection landed.
- `test_listen_and_accept_denied_without_network`: on a socketpair, where
  the kernel would answer `EINVAL`, it asserts `EACCES` (13), so the
  filter is what answered.
- `SeccompPolicyTest.test_v1_listen_and_accept_denied` evaluates the
  installed BPF program for both modes.

**Result.** Denied, with errno 13; no inbound connection. On 0.3.1 the live
test received `ok:b'inbound'`.

**Remaining limits.** A plugin can't be a server at all. That was never a
capability, but no plugin can now use `listen` even on a socketpair.
Outgoing connections are unchanged. Enforced only where the seccomp filter
is installed (Linux x86_64).

## 3. V2: signals to other processes

**Original behaviour.** Signal scoping exists only from Landlock ABI 6
(Linux 6.12). With the ruleset limited to ABI 5 (what 6.7–6.11 kernels
offer), all ten tested methods killed a separate victim process, as root
and as `nobody`:
- `kill(pid)` and `kill(-pgid)`;
- `tkill`, `tgkill`;
- `rt_sigqueueinfo`, `rt_tgsigqueueinfo`;
- `pidfd_open` + `pidfd_send_signal`;
- `fcntl(F_SETOWN)`, `fcntl(F_SETOWN_EX)` and `ioctl(FIOSETOWN)`, each
  followed by `O_ASYNC` I/O, which made the kernel send SIGIO to the
  victim.

With the real ABI 7 ruleset all ten were blocked. The 0.3.1 test
`test_cannot_signal_the_cli_process` was skipped below ABI 6.

**Fix.** The filter is built in the worker after `os.getpid()` and embeds
that PID (`_seccomp_program(allow_tcp, self_pid)`; a PID outside
`1 … 2³¹−1` is refused).

| System call | Rule |
|---|---|
| `kill`, `tgkill`, `rt_sigqueueinfo`, `rt_tgsigqueueinfo` | allowed only when argument 0 equals the worker's PID |
| `tkill` | denied (a thread ID can name any thread on the system) |
| `pidfd_open`, `pidfd_send_signal`, `pidfd_getfd` | denied |
| `fcntl` with `F_SETOWN`, `F_SETOWN_EX`, `F_SETSIG` | denied; other `fcntl` commands allowed |
| `ioctl` with `FIOSETOWN`, `SIOCSPGRP`, `TIOCSPGRP` | denied; other requests allowed |

Notes on the semantics:
- The argument is compared as the low 32 bits, the same `pid_t` (int) the
  kernel uses. `pid | 1<<32` is therefore treated as the worker's PID,
  exactly as the kernel would treat it. Tested.
- Process-group forms are all denied because argument 0 is then not the
  worker's PID: `kill(0, …)` (own group), `kill(-1, …)` (every process the
  user may signal), `kill(-pgid, …)`. Tested in the BPF evaluator for 0,
  −1, −PID, PID+1, 1 and 2³¹−1, and live for `kill(0)` and the parent.
- With argument 0 fixed to the worker's PID, `tgkill` and
  `rt_tgsigqueueinfo` can only reach the worker's own threads: the kernel
  returns `ESRCH` when the thread ID doesn't belong to that group.
- The worker is a single process (fork denied) and its PID can't be
  reused while it is alive, so "own PID" is the worker and nothing else.
- `worker.main` reports `signals` (Landlock scoping **or** this filter),
  and `required` mode now refuses to run without it.

**Not claimed.** Signals the kernel generates on its own are not affected:
SIGCHLD to the CLI when the worker exits, and signals the worker causes to
itself (SIGPIPE, SIGXCPU, SIGXFSZ, timers). Signal delivery through
`F_NOTIFY`, leases and similar goes to the file's owner, which the worker
can no longer set to another process. No protection on architectures
without the filter.

**Regression tests.**
- `SignalVectorTest.test_no_signal_reaches_another_process`: a clean child
  interpreter applies the worker's own `drop_capabilities`,
  `set_no_new_privs`, `apply_landlock` and `apply_seccomp`, with the
  Landlock ABI forced to 5 and as the kernel offers it. It then tries all
  ten methods, each against its own `sleep 60` victim in its own session.
  It asserts errno 13 for each call, that every victim is alive, and that
  signals to itself still work. The ABI 5 case asserts that scoping is off,
  so it tests the filter alone.
- `SelfSignalTest`: in a real worker, threads, `os.kill(getpid())`,
  `raise_signal` and `pthread_kill` work; `kill(getppid())` and `kill(0)`
  are denied.
- `SeccompPolicyTest.test_v2_signals_only_to_self` and
  `test_v2_sigio_ownership_denied`.
- **Changed existing test:** `test_cannot_signal_the_cli_process` (in
  `test_plugin_security`).
  - Its `skipUnless(landlock_abi() >= 6)` was removed, so it now runs
    wherever the sandbox runs. This makes the test stricter.
  - Its assertion changed from the text "Operation not permitted" to
    `PermissionError`, still with exit 3. Landlock answers `EPERM` and the
    filter answers `EACCES`; on ABI ≥ 6 the filter answers first. Both
    errnos are the same exception in Python.

**Result.** The signal-vector test ran as root and as `nobody`:
- both rulesets (ABI forced to 5, and the kernel's ABI 7): all ten calls
  returned errno 13 and every victim stayed alive;
- self-signals worked.

The baseline probe on 0.3.1 with ABI 5 killed every victim.

**Remaining limits.**
- Not run on a real ABI 4 or 5 kernel. ABI 5 was simulated by building the
  ruleset with ABI 5 rights on a 6.18 kernel, which is what an ABI 5 kernel
  would install.
- The CI runners have ABI 8.
- Plugins can no longer use `os.killpg`, `F_SETOWN` or `FIOSETOWN`, even on
  themselves.

## 4. V3: namespaces

**Original behaviour.** `unshare(CLONE_NEWUSER)` and then
`unshare(CLONE_NEWNET)` both succeeded in a 0.3.1 worker. That exposes the
kernel's namespace code paths, a common source of privilege-escalation
bugs. In 0.3.1 seccomp checked `clone` only for `CLONE_THREAD`.

**Fix.**
- `unshare` and `setns` are denied.
- `clone` is denied when any `CLONE_NEW*` bit is set (mask `0x7E020000`:
  NEWNS, NEWCGROUP, NEWUTS, NEWIPC, NEWUSER, NEWPID, NEWNET), even together
  with `CLONE_THREAD`.
- `clone3` already returned `ENOSYS`, because its flags live in memory the
  filter can't read. glibc then falls back to `clone`, which is checked.
- `CLONE_NEWTIME` (`0x80`) can be requested only through `unshare` or
  `clone3`, both unavailable.
- Namespace file descriptors for `setns` would need `/proc/<pid>/ns`
  (unreadable under Landlock) or pidfds (denied).

**Regression tests.**
- `NamespaceTest.test_namespace_operations_denied` checks, in a live
  worker, that each of these returns `EACCES`:
  - `unshare` with NEWUSER, NEWNET and NEWNS;
  - `setns(-1, 0)`, which would be `EBADF` without the filter;
  - raw `clone(CLONE_NEWUSER | SIGCHLD)`.
- `SeccompPolicyTest.test_v3_namespaces_denied` checks every `CLONE_NEW*`
  bit, alone and with the glibc thread flags.

**Result.** All denied with errno 13. On 0.3.1 the live test got `ok:0`
from `unshare`.

**Remaining limits.** x86_64 only. Kernel bugs reachable without namespaces
are out of scope.

## 5. V4: reply memory

**Original behaviour.** The 0.3.1 budget counted JSON *values*, not the
memory of the text. CPython stores a string with 1, 2 or 4 bytes per
character, chosen by its widest character. A 64 MiB reply holding one
emoji decoded to a 4-byte-per-character string and then to an equally wide
parsed value. 0.3.1 **accepted** that reply with a peak of 537 MB (8.0×),
measured with `tracemalloc`; with a `\ud83d\ude00` escape, 487 MB.
SECURITY_MODEL.md claimed hostile replies peaked at 251 MB. That was true
only for the shapes measured then.

**Fix** (`isolation.text_width`, `_check_text_budget`). Before decoding,
the raw bytes are scanned for the widest character the text or any parsed
string can contain:

| Width | Found in the raw bytes |
|---|---|
| 4 | a 4-byte UTF-8 lead byte (`F0`–`F4`), or a `\uD800`–`\uDBFF` escape (a high surrogate may pair into an astral character) |
| 2 | a UTF-8 lead byte for U+0100–U+FFFF (`C4`–`EF`), or a `\u` escape above `00FF` |
| 1 | otherwise |

The reply is rejected when `len(raw) × width > 128 MiB`
(`MAX_REPLY_TEXT_BYTES`), in `_decode_and_parse` (the `exchange` path) and
in `parse_response`. The scan is conservative: an escaped backslash
followed by `u` also counts as an escape.

**Regression tests** (`ReplyBudgetTest`).
- `test_text_width`: classification, including upper-case escapes and a
  lone low surrogate (width 2).
- `test_wide_64_mib_reply_rejected_before_decoding`: three variants (raw
  emoji, lower-case escape, upper-case escape). Each is rejected as
  `protocol` with "text budget", and the `tracemalloc` peak stays under
  8 MiB beyond the raw buffer, which shows nothing was decoded.
- `test_accepted_worst_cases_stay_under_measured_bound`: five accepted
  worst cases (emoji at 32 MiB, escape at 32 MiB, BMP at 64 MiB, BMP escape
  at 64 MiB, ASCII at 64 MiB). Each must peak below 6 × 64 MiB (402 MB).
  This is a guard on the fix, not a regression test: 0.3.1 passes it too,
  because these replies are within the bound there as well.
- `test_parse_response_applies_the_same_budget`.

**Result** (CPython 3.13, `tracemalloc`; probe log in TEST_RESULTS part A):

| Reply (64 MiB unless stated) | 0.3.1 | 0.3.2 |
|---|---|---|
| ASCII + one emoji | accepted, 537 MB | rejected before decoding, 67 MB |
| ASCII + `\ud83d\ude00` | accepted, 487 MB | rejected, 67 MB |
| ASCII + emoji, 32 MiB | accepted | accepted, 268 MB |
| ASCII + `\u4e00` escape | accepted | accepted, **319 MB** (highest measured) |
| CJK text | accepted | accepted, 268 MB |
| ASCII | accepted, 134 MB | accepted, 134 MB |

**Remaining limits.**
- This is a structural budget, **not a memory ceiling**. The parent has no
  `RLIMIT_AS`.
- The 319 MB figure is the highest *measured*, not a proven maximum.
  Per-object overhead and the parser's intermediate buffers aren't
  budgeted.
- Memory reported by `tracemalloc` is Python allocations; RSS is higher.
- Compatibility: a reply containing an astral character is limited to
  32 MiB, and a reply containing non-Latin-1 text to 64 MiB. The CLI's
  `--json` output limit is 16 MiB, so text output is the only path that
  could use more.

## 6. V5: total writes

**Original behaviour.** `RLIMIT_FSIZE` limited each file to 64 MiB, but
nothing limited the number of files. On 0.3.1, 4 × 64 MiB = 256 MiB were
written to temp storage; any number more would have been possible.

**Fix** (`isolation._WriteMeter`; `registry._call` passes the writable
directories as `watch`).
- **Baseline.** At start, the parent walks the writable directories:
  `ctx.temp_dir` (new and empty) and `ctx.output_dir`.
  - If one holds more than 20,000 entries the run is refused
    (`unavailable`), so each walk stays bounded.
  - If one can't be read the run is refused.
- **Samples.** Every 20 ms, or twice the time the last walk took if that
  is longer, while the worker runs.
  - Each sample walks the directories again with `os.scandir`. Symlinks
    aren't followed; hard links count once per name, which overcounts.
    The walk stops at baseline + 10,000 entries.
  - It also stats `/proc/<pid>/fd/*` and adds regular files with
    `st_nlink == 0`: unlinked files still held open, `O_TMPFILE` files and
    memfds. A directory walk would never see these, and with 64 open files
    × 64 MiB they could hold about 4 GiB.
- **After exit.** One more directory walk.
- **Limits** (growth over the baseline): 256 MiB of allocated blocks
  (`st_blocks × 512`) and 10,000 new entries. Over either limit, the
  worker's process group is killed: `agent_crash`, "write limit exceeded".
- **Fail closed.** If, during a sample, a directory can't be read or a
  live worker's fd table can't be read, the worker is killed. Examples: a
  plugin that `chmod 000`s a directory, or calls
  `prctl(PR_SET_DUMPABLE, 0)`, when the CLI isn't root.
- **Exception: an exiting worker.** As non-root, `/proc/<pid>/fd` of a
  process that has released its address space is root-owned until it is
  reaped. That is recognized from `/proc/<pid>/stat` (state Z/X or vsize 0)
  and counted as "no open files".
- **Cleanup.** Temp storage and the worker's directory are now removed
  even if the plugin made parts unreadable: permissions are restored
  (0700, symlinks not followed) and removal retried, after the process
  group is dead. In 0.3.1 `rmtree(ignore_errors=True)` left such trees
  behind silently; that was found while testing V5.

**Regression tests** (`WriteLimitTest`, 11). Every run uses a private temp
root and asserts that it is empty afterwards: no temp storage and no
worker directory left behind.
- 5 × 60 MiB files, each under the per-file limit → killed.
- 10,001 empty files → killed ("new files or directories").
- 5 × 60 MiB unlinked open files, then a 20 s sleep → killed in under 15 s,
  so it was caught while running.
- Same with memfds.
- Files written through descriptors after their directories, and the temp
  root, were made unreadable → killed. As root the data is counted; as
  `nobody` the run fails because it can't be measured. Both were run.
- A non-dumpable worker with unlinked files → killed (counted as root;
  "cannot read the worker's open files" as `nobody`).
- 20 × 1 MiB → succeeds.
- Output directory with 200 MiB and 50 pre-existing entries, plugin adds
  180 MiB → succeeds: only growth counts.
- Output growth of 300 MiB → killed.
- Output directory with 20,001 entries → refused, nothing written.

**Result.** All pass as root and as `nobody`. On 0.3.1, 9 of the 11
fail (one of them because a constant is missing). The two controls pass,
as intended.

Overshoot, measured by writing to `output_dir` as fast as possible and
measuring what was left (3 runs each):

| Sampling interval | 50 × 60 MiB files | 3,000 × 1 MiB files |
|---|---|---|
| 100 ms (first version) | 417, 516, 604 MiB | 289, 316, 437 MiB |
| 20 ms (final) | 299, 301, 343 MiB | 259, 282, 297 MiB |

A walk of a 20,000-entry output directory took about 38 ms, so with such a
directory the interval grows to about 77 ms.

**Remaining limits.**
- **Not a quota.** Overshoot is the data written between samples plus the
  kill latency; up to 343 MiB was measured on this machine. It scales with
  write speed.
- What reached `output_dir` before the kill stays there.
- Deleting pre-existing files in `output_dir` offsets growth.
- A file mapped with `mmap`, then closed and unlinked, is invisible to the
  meter. It is bounded only by `RLIMIT_AS`.
- Sampling costs parent CPU: a walk every 20 ms (more for large output
  directories).
- Plugins that legitimately write more than 256 MiB, or use an output
  directory with more than 20,000 entries, now fail.
- A non-root CLI fails plugins that make themselves non-dumpable (some
  security libraries do).

## 7. V6: import-path reads

**Original behaviour.** The worker's read set was the whole import path.
A `PYTHONPATH` entry `/tmp/proj` holding `.env` let a plugin read
`API_KEY=sk-test-SECRET`.

**Fix** (`integrity.import_read_paths`, `sandbox.list` in the request,
`apply_landlock(list_paths=…)`).
- **Full read:**
  - zip/egg files on the path;
  - directories named `site-packages` or `dist-packages`;
  - this interpreter's standard library (the worker runs the same one);
  - the plugin's own root, `--root` and the runtime allowlist, as before.
- **Listing only:** every other directory on the path gets Landlock
  `READ_DIR` alone, so names can be listed.
- **Importable children of those directories:** regular packages (a
  subdirectory with an `__init__` module, identifier name) and module
  files (identifier stem, an import suffix) get full read.
  - Only the first 4,096 entries of each directory are examined.
  - Symlinked children are skipped, because a rule would follow the link.
- **Reporting:** `enforcement.list_rules`.

**Deviation from the assessment.** The assessment planned listing-only
entries without any child grants. That would have broken `xxagi` itself
whenever it is loaded from a source checkout on `PYTHONPATH` (as in the
tests and CI), and any dependency installed that way. Granting importable
children keeps imports working and still denies the non-code files that
were the finding.

**Regression tests.**
- `ImportReadPathsTest` (no sandbox needed):
  - classification of a directory holding `.env`, `config.json`, `data/`,
    a module, a package, a namespace package and a symlinked module, plus
    a `site-packages` directory;
  - the standard library and a zip file stay fully readable.
- `ImportPathTest.test_secrets_unreadable_imports_work`, a live worker
  with that layout on the CLI's `sys.path`:
  - `.env`, `config.json` and `data/notes.txt` → `EACCES`, and no secret
    appears in the output;
  - the module, the package and the `site-packages` dependency import;
  - the documented limits are asserted as well (listing works, package
    data is readable, `site-packages/.env` is readable, namespace packages
    and symlinked modules fail to import), so a change to them can't go
    unnoticed.

**Result.** The secrets are denied and the imports work. On 0.3.1 the test
read `API_KEY=sk-test-SECRET`.

**Remaining limits.**
- `site-packages` and `dist-packages` stay fully readable, including
  anything a user stores there.
- In other import-path directories, all names (recursively) are listable,
  and every file inside a package directory is readable, not only modules.
- Namespace packages and symlinked modules outside `site-packages` can no
  longer be imported.
- A single-module plugin can't read sibling files.
- The check that a directory is a `site-packages` directory is by name. A
  directory named `site-packages` anywhere on the path is fully readable.
- The shared-library directories remain readable (0.3.1 limit).

## 8. Syscall coverage review

Done as required by the task, for the x86_64 filter:
- **Architectures.** Only `AUDIT_ARCH_X86_64` passes. i386 (`int 0x80`,
  where `socketcall` and the old `signal` calls live) and x32 (bit 30) are
  denied first. No aarch64 filter exists: there, `required` plugins are
  refused and `--best-effort` plugins have none of these restrictions.
- **Alternative interfaces.**
  - io_uring (which can accept, listen, connect and open) is denied.
  - `clone3` returns `ENOSYS`, so only the inspectable `clone` is used.
  - `pidfd_*` is denied.
  - `process_vm_*`, `ptrace` and `kcmp` on other processes are refused by
    Landlock's ptrace restriction (outside the domain).
  - TTY `TIOCSIG` needs a pty master: `/dev/ptmx` is not readable.
- **Signals.** `kill`, `tkill`, `tgkill`, `pidfd_send_signal`,
  `rt_sigqueueinfo`, `rt_tgsigqueueinfo` and process-group semantics are
  covered in §3. Self-only is guaranteed for these calls because argument 0
  must equal the PID of a single-process worker and the kernel enforces the
  thread-group relation for `tgkill`. It is **not** claimed for
  kernel-generated signals.
- **Mutation check.** Each of 25 rules was weakened one at a time, and the
  BPF policy tests caught every one (list in TEST_RESULTS part A).

## 9. Verification

Commands, logs and results are in [TEST_RESULTS.md](TEST_RESULTS.md),
part A. Summary:

All runs are of `a31f9ee`, the last code/test/script commit.

| Check | Command | Result |
|---|---|---|
| Release check | `scripts/release_check.sh` with CPython 3.9.25, 3.10.20, 3.11.18, 3.12.3, 3.13.18 (×2 builds) | compileall ok; 3 full runs each: **362 tests, OK, 1 skip** (root-only `test_real_chmod_000`); every module alone OK (incl. the new module, 31); all CLI smoke tests ok; `overall: PASS` |
| Warnings as errors | `python3 -X dev -W error -m unittest discover` | 362, OK, 1 skip (the same) |
| Full suite as `nobody` | `runuser -u nobody …` | 362, **OK, 0 skips** |
| Security gate, local | `scripts/security_verify.py run --context root` / `--context unprivileged` (as `nobody`) | **123/123 passed, 0 skipped**, both |
| Security gate, CI | workflow `security-verification`, run 50700848439 (kernel 7.0, Landlock ABI 8) | **success: 123/123, 0 skipped**, unprivileged and root |
| Regression tests on 0.3.1 code | new module with `src` of `ec597f2` | 28 of 31 fail, root and `nobody` (A.6) |
| Original probes on final code | baseline harness, real CLI | V1 denied, no inbound; V3 denied; V5 killed at the limit; V6 `.env` denied; V2 all 10 vectors denied with ABI 5 and 7, as root and `nobody`, victims alive |
| Mutation check | 25 seccomp mutations; 10 V4–V6 mutations as root, 4 more as `nobody` | all killed in the end. The two root survivors are non-root-only paths, killed as `nobody`. One mutation survived until the test was extended (A.9) |

Four defects in the 0.3.2 work were found by these checks and fixed
(TEST_RESULTS A.9, D1–D4). One of them, D1 (unreadable temp directories
left behind), also existed in 0.3.1.

**Tests changed:**
- one existing test strengthened (§3);
- none removed;
- no skip added.

The gate's expected count went from 92 to 123. Its zero-skip threshold
went from ABI 6 to ABI 4, because no gated test needs more since the
signal test stopped depending on scoping.

## 10. Environment limits (not converted into results)

- **Landlock ABI 4/5.** No ABI 4 or 5 kernel was available. The ABI 5
  behaviour is simulated with a forced ruleset (§3). The gate's "zero skips
  from ABI 4" rests on the fact that no gated test is conditioned on more
  than ABI 4 any longer. It has not been observed on such a kernel.
- **`CAP_SYS_RESOURCE`.** Root in this container lacks it (as in 0.3.1).
  The CI runners have it.
- **Architectures.** Only x86_64 was tested. Nothing in 0.3.2 applies
  elsewhere.
- **Memory figures** are `tracemalloc` measurements on CPython 3.13, not
  RSS, and not bounds.
- **Overshoot figures** depend on this machine's write speed.

## 11. Commits

`git log ec597f2..` on the branch, in order:

- `a13046d` Stage 0.3.2: assessment and baseline reproduction of V1-V6
- `7cdcb29` Seccomp: deny listen/accept, namespace syscalls, and signals to other processes (V1-V3)
- `3caee86` Reply text budget scaled by character width, checked before decoding (V4)
- `7521e48` Aggregate write limit for temp storage and write_output, enforced by sampling (V5)
- `3fedd87` Remove worker trees the plugin made unreadable; fail closed when writes can't be measured
- `50517aa` Import-path entries outside site-packages are listing-only (V6)
- `8d537c4` Write meter: tolerate an exiting worker's root-owned /proc fd directory
- `5a77170` Security gate: add test_sandbox_remediation, 123 tests, zero skips from Landlock ABI 4
- `0af0886` Version 0.3.2; security model, plugin guide, architecture and README updated for V1-V6
- `a31f9ee` Remediation tests: create memfd through the system call (uv CPython 3.9 lacks os.memfd_create)

The documentation commits that follow change no code.

No pull request was opened, nothing was merged, and no release was
published. PR #2 and PR #3 were not touched.
