# XX-AGI Security Model (Stage 0.3.2)

This document states what XX-AGI does and does not protect against, and
which mechanism enforces each protection. It is **not production-ready**.
The plugin isolation described in §6 is real and kernel-enforced **only on
Linux x86_64 with Landlock ABI ≥ 4 and seccomp**. Everywhere else, a plugin
either doesn't run or, if you explicitly accept it with `--best-effort`,
runs with only the protections that could be set up there (process
separation and resource limits at least).

Stage 0.3.1 closed four findings of an independent audit: an over-broad
read allowlist, unrestricted UDP and UNIX sockets, privileged workers that
kept every capability, and parent memory spent on hostile replies. Details
and probe evidence are in [STAGE_0_3_1_ASSESSMENT.md](STAGE_0_3_1_ASSESSMENT.md)
and [STAGE_0_3_1_REPORT.md](STAGE_0_3_1_REPORT.md).

Stage 0.3.2 closed or reduced six findings of a follow-up self-review
(same author, not independent): `listen()` without `bind()`, signals to
other processes on Landlock ABI 4–5, namespace creation and entry, reply
memory amplified by wide characters, no total disk limit, and readable
files next to code on the import path. Each was reproduced on the 0.3.1
code before it was changed. Details, evidence and what remains open are in
[STAGE_0_3_2_ASSESSMENT.md](STAGE_0_3_2_ASSESSMENT.md) and
[STAGE_0_3_2_SECURITY_REMEDIATION_REPORT.md](STAGE_0_3_2_SECURITY_REMEDIATION_REPORT.md).

The Stage 0.3.2 closure fixed five findings of a second self-review of
commit 85efcf7 (same author again, not independent). The 0.3.2 text
claimed more than it enforced: `prlimit64` on another process (the kernel
then kills it), scheduling and I/O priority changes to other processes of
the same user, unsampled writes once a worker closed its pipes, writes
through shared mappings of deleted files, and deep directory trees that
broke cleanup. Shared System V IPC, POSIX message queues and keyrings are
now denied too. Details are in
[STAGE_0_3_2_SECURITY_FINAL_REPORT.md](STAGE_0_3_2_SECURITY_FINAL_REPORT.md).

## 1. What code can do

| Capability | Built-in agents (in-process) | Trusted plugin, Linux x86_64, Landlock ≥ ABI 4 + seccomp (default `required`) | Trusted plugin, `--best-effort` without Landlock or seccomp |
|---|---|---|---|
| Read files | Researcher only, under `--root`, regular files ≤ 2 MB | Derived runtime allowlist (stdlib, `lib-dynload`, shared-library directories, xxagi), own files, `site-packages`/`dist-packages` entries of the import path, optional time zone/locale/urandom; other import-path directories only their packages and module files, plus listing (0.3.2); `--root` only with `read_root` (§6.2) | Anything the user can read |
| Write or modify files | No | Only `ctx.temp_dir` (`temp_storage`) and the approved `ctx.output_dir` (`write_output`); 64 MiB per file, total growth limited by sampling (§5, 0.3.2) | Anything the user can write; 64 MiB per file, total growth sampled |
| Create processes, execute programs | No | No: seccomp denies `fork`, `vfork` and non-thread `clone` for every UID; Landlock denies execute on every path. Threads are allowed | `RLIMIT_NPROC=0` (non-root only; also blocks threads) |
| Create or enter namespaces | No | No: seccomp denies `unshare`, `setns` and `clone` with any `CLONE_NEW*` flag; `clone3` returns `ENOSYS` (0.3.2) | Yes, where the kernel allows unprivileged user namespaces |
| TCP | No | Connect only to approved ports with `network`; `bind`, `listen`, `accept` and `accept4` always denied (0.3.2: `listen` without `bind` used to auto-bind a port) | Yes |
| UDP, UNIX sockets (pathname and abstract), raw, packet, netlink, SCTP, MPTCP | No | Denied by seccomp, with or without `network`. Only AF_UNIX *stream* socketpairs can be created | Yes |
| io_uring, x32 and i386 (`int 0x80`) system calls | n/a | Denied by seccomp | Yes |
| Signal other processes | No | Denied on every Landlock ABI (0.3.2): seccomp allows `kill`, `tgkill`, `rt_sigqueueinfo` and `rt_tgsigqueueinfo` only with the worker's own PID as target, denies `tkill` and the pidfd calls, and denies SIGIO/SIGURG ownership changes. Landlock ABI ≥ 6 scoping applies in addition. Since the closure, also no kernel-generated signal through another process's limits (`prlimit64` below) | Yes |
| Change other processes: resource limits, scheduling, CPU affinity, nice and I/O priority, debugging | No | Denied (0.3.2 closure): seccomp allows `prlimit64`, `sched_setparam`, `sched_setscheduler`, `sched_setaffinity`, `sched_setattr`, `setpriority` and `ioprio_set` only on PID 0 or the worker's PID (single-process forms only); `ptrace`, `process_vm_readv`/`writev`, `kcmp`, `migrate_pages`, `move_pages`, `perf_event_open`, `process_madvise`, `process_mrelease` always denied. Reading another process's scheduling settings (`getpriority`, `sched_get*`) is still allowed | Yes, for processes of the same user |
| System V IPC, POSIX message queues, keyrings | n/a | Denied by seccomp (0.3.2 closure): these objects are shared by every process of the user or system and Landlock doesn't mediate them | Yes |
| Hold storage out of the write limit's sight: pass descriptors (`sendmsg`, `sendmmsg`), new Landlock rulesets or domains, `fallocate` past the file size | n/a | Denied by seccomp (F5 remediation): `sendmsg`/`sendmmsg` and the three Landlock calls with EACCES; `fallocate` with any mode but 0 with EOPNOTSUPP. Sending with `send`/`sendto` and receiving are unaffected | Yes |
| Capabilities (as root) | n/a | All dropped (bounding, ambient, effective, permitted, inheritable) and verified | All dropped on x86_64; kept elsewhere |
| See environment variables | n/a | Only `PATH`, `LC_ALL`, `HOME`, `TMPDIR` | Same (the environment is replaced in either case) |
| Affect the CLI process (monkeypatching, stdout, exit status) | n/a (it *is* the CLI) | No: separate process, JSON protocol, re-validated in the parent | No (process separation doesn't depend on Landlock) |
| CPU time, memory, file size, open files | Bounded by the limits in §5 | Wall and CPU time `--timeout`; address space `--memory-mb`; 64 open files; no core dumps. Hard limits can't be raised, even by UID 0 | Same; on x86_64 the capability drop still applies |
| Persist anything between calls | No | Only in `output_dir`, if granted | Yes |

The built-in agents use only the Python standard library. They don't open
sockets, spawn processes or write files. They run in the CLI process,
unchanged from 0.2.2.1.

## 2. Plugin trust model

Implemented in `registry.py`, `plugin_config.py`, `integrity.py` and
`plugin_admin.py`. The user-facing workflow is in [PLUGINS.md](PLUGINS.md).

### 2.1 Trust levels

| Level | Who | How it runs |
|---|---|---|
| built-in | `researcher`, `analyst` | In-process. Can't be replaced or shadowed by a plugin |
| trusted | A plugin with a valid approval whose pinned identity matches the installed files | Separate worker process with only its granted capabilities |
| untrusted | Any discovered plugin without an approval (the default) | Never imported |
| disabled | Explicitly disabled (`xx plugins disable`) | Never imported |

Rejected, quarantined, failed and missing are statuses of a plugin that
*would* be trusted but can't run now. See [PLUGINS.md](PLUGINS.md) §2.2.

### 2.2 Rules

1. **Discovery is not trust.** Entry points in `xxagi.agents` are read from
   package metadata. Discovery, `xx plugins` and `xx plugins inspect` never
   import plugin code.
2. **Trust comes only from the trust file** (`plugins.json` in the config
   directory), written by `xx plugins trust`. `XXAGI_TRUSTED_PLUGINS`, the
   0.2.x mechanism, grants nothing in 0.3 and prints a warning. An
   environment variable can be set by anything that launches the CLI, and
   it can't pin what was approved.
3. **An approval pins identity**: entry point (`module:attr`), distribution
   (`name==version`) and a SHA-256 fingerprint of the plugin's files (§7).
   Any mismatch makes the plugin `rejected`, and it isn't imported.
4. **Unambiguous names.** Names must match `^[a-z][a-z0-9_-]{0,31}$`. A name
   used by a built-in, or by more than one installed entry point, is
   rejected for every claimant.
5. **Capabilities are explicit.** The manifest declares them. The approver
   must grant exactly that set: an undeclared grant or an ungranted
   declaration is refused at approval time, and both are re-checked at
   every load. Permission decisions live in the trust file, never in plugin
   metadata. A manifest is a request, not a proof of anything.
6. **Two checks, at registration and at execution.** Registration
   (the first use in an invocation) checks the trust record, quarantine
   state, manifest and fingerprint, then runs `describe` in a sandboxed
   worker. Immediately before each `run`, the trust file, state and files
   are read and hashed again. If anything changed since registration, the
   call fails as `agent_blocked`.
7. **Fail closed.** An unreadable, malformed, group-writable or foreign-owned
   trust file means no plugin is trusted. An invalid state file blocks every
   plugin. A missing sandbox, when enforcement is `required`, blocks the
   plugin before its code is imported. An unknown capability, manifest
   version or plugin API version is rejected.
8. **Auditable.** Trust, disable, revoke, reset and automatic quarantine are
   appended to `audit.log` (JSON Lines, rotated at 1 MiB) with the pinned
   identity and grants. Individual successful runs are not logged.

What "trusted" still means: you decided to run this code. With `required`
enforcement on a Landlock kernel, it runs with the narrow permissions in §1.
With `--best-effort` on a system without Landlock, it runs with all of your
user's file and network access, in a separate process.

### 2.3 Install-time code

Nothing here protects against code that runs during `pip install` (for
example, build backends and `setup.py`). Install only packages you'd run.

## 3. Filesystem behavior (Researcher)

Implemented in `src/xxagi/fs.py`:

- The search root is resolved once with `realpath`. A root given as a
  symlink is resolved and accepted (the user chose it explicitly).
- **Symlinks are not followed by default** (`-o symlinks=skip`). Each skipped
  link is counted in `data.skipped.symlink` and a warning is printed.
- `-o symlinks=inside` follows a link only if its fully resolved target is
  inside the root. Links that resolve outside are refused, listed in a
  warning and counted in `data.skipped.symlink_outside_root`. Directory loops
  are detected by `(st_dev, st_ino)`.
- Only regular files are read. FIFOs, sockets and device files are skipped,
  so a named pipe can't block the scan.
- Files are opened with `O_NOFOLLOW | O_NONBLOCK`, then checked with `fstat`
  on the open descriptor. A file swapped for a symlink after discovery is
  refused (`ELOOP`) and reported in `data.errors`.
- **Linux only:** after opening, the descriptor's real path
  (`/proc/self/fd/N`) is checked against the root. This also defeats a
  parent *directory* swapped for a symlink between discovery and open.
- Files over 2,000,000 bytes, and files with a NUL byte in their first 8 KiB
  (treated as binary), are skipped and counted.
- Permission errors, vanished files and unreadable directories are recorded
  in `data.errors` (first 100) and `data.errors_total`, with a warning on
  stderr. They're never silently dropped.
- `.git`, `.hg`, `.svn`, `node_modules`, `__pycache__`, `.venv` and `venv`
  are not descended into.

Residual filesystem risks:

- **Hard links** to files outside the root can't be told apart from
  ordinary files and are read. This requires someone who can create files
  inside the root on the same filesystem.
- On **macOS and Windows** there's no post-open path check, so a parent
  directory swapped for a symlink during a scan (a race) could expose a file
  outside the root. Windows junctions and reparse points aren't specifically
  handled. Neither platform has been tested.
- Bind mounts inside the root are followed like ordinary directories.

## 4. Output safety

File names, file contents, plugin descriptions, warnings and error messages
can contain terminal escape sequences or deceptive Unicode. Before printing,
`xxagi.sanitize.safe_text` escapes:

- C0/C1 control characters (keeping TAB in content), shown as `\xNN`.
- Unicode bidirectional overrides U+202A–U+202E and U+2066–U+2069
  ("Trojan Source").
- Lone surrogates from undecodable file-name bytes, shown as `\udcNN`.

JSON output is strict (since 0.2.1). Agent results are checked by
`xxagi.strictjson` using exact type checks. No `default=str` conversion is
done, so unsupported objects are rejected instead of being turned into
strings like `<Foo object at 0x…>`. The check never invokes `__str__`,
`__repr__`, properties or metaclass hooks of agent-supplied values. Before
0.2.1, an object with a failing `__str__` could crash the CLI with an
uncaught exception. Output never contains `NaN`, `Infinity`, non-string
keys or invalid Unicode. Exception messages from agent code are formatted
with `describe_exception()`, which tolerates a failing `__str__`.

## 5. Resource limits

| Limit | Value | Where |
|---|---|---|
| Input (argument or stdin) | 10,000,000 bytes | `cli.MAX_INPUT_BYTES` |
| Agent output passed downstream | 10,000,000 characters | `agent.MAX_OUTPUT_CHARS` |
| Agents per pipeline | 16 | `cli.MAX_PIPELINE` |
| Researcher `limit` | 1–10,000 (default 50) | option |
| Researcher search terms | 32 | `researcher.MAX_TERMS` |
| Researcher file size | 2,000,000 bytes | `fs.MAX_FILE_BYTES` |
| Researcher line excerpt | 300 characters | `researcher.MAX_LINE_CHARS` |
| Analyst `top` | 0–1,000 (default 10) | option |
| Analyst numbers analyzed | 1,000,000 | `analyst.MAX_NUMBERS` |

| Strict JSON size: any string or key, each validated value, and each JSON document | 16,777,216 bytes (16 MiB), UTF-8 | `strictjson.MAX_JSON_BYTES` |
| Strict JSON values per validated value | 1,000,000 | `strictjson.MAX_NODES` |
| Strict JSON nesting depth | 64 | `strictjson.MAX_DEPTH` |
| Strict JSON integer size | 4,096 bits | `strictjson.MAX_INT_BITS` |
| Researcher hit data per run | 12,582,912 bytes (¾ of the JSON limit) | `researcher.data_budget()` |
| Agent exception text in error output | 2,000 characters | `strictjson.MAX_MESSAGE_CHARS` |

Not limited: total number of files or total time of a Researcher scan
across a very large tree. Use a narrow `--root`.

### Strict JSON size limit (since 0.2.2)

**Why 16 MiB.** Input is capped at 10 MB. The largest ASCII result a
built-in agent produces at maximum settings (Researcher, 10,000 hits of
300-character lines) serializes to about 7 MB with `--json`, so 16 MiB fits
it with room to spare. It also keeps the memory a single JSON document can
take bounded and small. It's a module constant, not a user setting, which
avoids a new configuration path.

**How it's enforced.**

1. While validating (`strictjson.check`), each string and dict key is
   measured in UTF-8 bytes. A string with more characters than the limit is
   rejected without being encoded or copied. The compact serialized size of
   the whole value, counting every string, key, number and separator at
   every level, is a lower bound on the output size. It stops at the limit.
2. The walk keeps one iterator per open container (≤ 64), never a list of a
   container's children. It counts each value as it reaches it, so the node,
   depth and size limits apply before any large temporary structure exists.
   Measured with `tracemalloc` on the same machine: validating a
   2,000,000-element list allocated about 278 MB before rejecting it in
   0.2.1; in 0.2.2 the peak is under 1 MB.
3. While serializing (`strictjson.dumps`), the output is produced in chunks
   and counted. Output is ASCII, so characters equal bytes. It stops as soon
   as the total would pass the limit. Nothing is returned or written unless
   the whole document fits. Options that could convert values or relax the
   checks (`default`, `cls`, `allow_nan`, `ensure_ascii`, `check_circular`)
   are refused. Formatting options are validated before encoder creation:
   integer indentation is at most 8 spaces per level, indentation strings contain only JSON
   whitespace and are at most 8 characters, separators are bounded comma/
   colon forms with at most 4 trailing JSON-whitespace characters, and
   `sort_keys` must be an exact bool. `max_bytes` must be a positive exact
   integer no greater than the global 16 MiB ceiling. `skipkeys=True` is
   refused.
4. Integer size accounting is exact: the decimal digit count is computed
   with bounded integer comparisons rather than `str(int)`, avoiding both
   approximation errors and Python's configurable integer-to-string limit.

**Errors.** Oversized agent data → `agent_contract` (exit 3). Oversized
`--json` document → `serialization` (exit 3), and stdout holds only the
error document. Exit codes are unchanged.

**Known consequences and limitations.**

- JSON output is ASCII-escaped, so each non-ASCII character takes 6 bytes
  (12 for characters outside the Basic Multilingual Plane), and each
  control character 2 to 6. A result well under 16 MiB of text can
  therefore be refused in `--json` mode. Measured: Researcher with
  `-o limit=10000` over 300-character lines takes about 7 MB for ASCII text
  (accepted) but more than 16 MiB for accented or CJK text (refused). The
  same searches succeed in text mode.
- `Result.data` and `Result.warnings` are each validated against the full
  limit. The combined document is enforced at output time.
- Peak memory while serializing is about the limit (the collected output)
  plus the escaped form of the largest single string (up to 6 times its
  UTF-8 size), plus a copy when the chunks are joined.
- `Result.output` (text) is still limited by characters (10,000,000), not
  bytes, so text-mode output isn't bounded by the JSON limit.
- **This is resource protection, not isolation.** For built-in agents,
  which run in-process, the validator detects a container changing size
  during the walk, and `dumps` re-validates. Plugins no longer share the
  CLI's memory (§6). Their results arrive as bytes and are decoded and
  validated by the parent, so a plugin can't change them after validation.

### Plugin worker limits (since 0.3)

| Limit | Value | Where |
|---|---|---|
| Wall-clock time per worker call | trust record `timeout_seconds`, 1–600 s (default 30) | `isolation.exchange` |
| CPU time per worker | same value, `RLIMIT_CPU` | `sandbox.apply_rlimits` |
| Address space | trust record `memory_mb`, 128–8192 (default 512), `RLIMIT_AS` | `sandbox.apply_rlimits` |
| Open files | 64 | `RLIMIT_NOFILE` |
| Core dumps | 0 | `RLIMIT_CORE` |
| File size | 64 MiB per file with `temp_storage` or `write_output`, 0 otherwise. This is a per-file limit, not a total | `RLIMIT_FSIZE` |
| Total writes (0.3.2) | Growth of the writable directories over their state at start, plus regular files the worker holds open with no name (unlinked, `O_TMPFILE`, memfd): ≤ 256 MiB of allocated blocks and ≤ 10,000 new entries. Every thread is measured: each one's descriptor table and the shared memory map, read from a thread that still has it (F-1 remediation). A worker with more than 256 threads fails the run. Deleted files the worker still maps (shared or private) count too (F5 remediation): measured through `/proc/<pid>/map_files` where it can be stat'ed (root), otherwise charged 65 MiB each (`RLIMIT_FSIZE` + 1 MiB, or more if a larger file was already in a writable directory). Each file counts once. **Sampled, not a quota**: checked every 20 ms (or twice the walk time, if longer) from start until the worker process has exited, whether or not it still has its pipes open, and once after it exits, and the worker is killed when a sample is over. It can write more between samples: up to 343 MiB measured with a fast writer (§6.3). A `write_output` directory with more than 20,000 entries is refused | `isolation._WriteMeter` |
| New processes | Denied by seccomp for every UID (threads allowed). `RLIMIT_NPROC=0` only where seccomp is unavailable (ignored for root, and blocks threads) | `sandbox._seccomp_program`, `RLIMIT_NPROC` |
| Raising any hard limit | Impossible: `CAP_SYS_RESOURCE` is dropped with every other capability, also for UID 0 | `sandbox.drop_capabilities` |
| Request (task + options) | 48 MiB | `worker.MAX_REQUEST_BYTES` |
| Response | 64 MiB; larger kills the worker (`agent_protocol`) | `isolation.MAX_RESPONSE_BYTES` |
| Response text (0.3.2) | Bytes × widest possible character width (1, 2 or 4 bytes per character in CPython, estimated from the raw bytes, `\uXXXX` escapes included) ≤ 128 MiB, checked **before** decoding. A structural budget, not a memory ceiling: the parent sets no `RLIMIT_AS`. Measured parse peaks for accepted replies: ≤ 319 MB (§8) | `isolation.MAX_REPLY_TEXT_BYTES` |
| Values in a response | ≤ 2,065,536 structural characters (`,` `[` `{`) outside strings, and ≤ twice that in strings, counted **before** parsing | `isolation.MAX_REPLY_STRUCTURE` |
| Diagnostics kept (stdout + stderr of the worker) | 64 KiB; the rest is counted and dropped | `isolation.MAX_DIAGNOSTIC_BYTES` |
| Manifest | 64 KiB; ≤ 64 plugins | `integrity` |
| Fingerprinted plugin tree | ≤ 10,000 files, ≤ 256 MiB | `integrity` |
| Trust and state files | 1 MiB each | `plugin_config.MAX_CONFIG_BYTES` |
| Consecutive failures before quarantine | 3 | `plugin_config.FAILURE_THRESHOLD` |

## 6. Plugin isolation

### 6.1 Options considered

| Option | Isolates memory/crashes | Restricts files/network | Portable | Decision |
|---|---|---|---|---|
| In-process (0.2.x) | No | No | Yes | Rejected: no Python-level check can contain Python code |
| Subprocess only | Yes | No | Yes | Used as the base layer everywhere |
| Subprocess + rlimits + Landlock | Yes | Files and TCP (kernel) | Linux ≥ 5.13 (filesystem), ≥ 6.7 (TCP) | **Selected** (0.3): stdlib-only via `ctypes`, no privileges, no new dependencies |
| + seccomp-BPF filter + capability drop | Yes | All socket types, io_uring, process creation; no capabilities | Linux x86_64 (filter hand-assembled for x86_64 system call numbers) | **Added in 0.3.1**: closes UDP and UNIX sockets, which Landlock can't, and works for UID 0 |
| Network namespace (unprivileged user namespace) | — | UDP yes; pathname UNIX sockets **no**; approved TCP **impossible** | Needs user namespaces (often disabled) | Rejected in 0.3.1 |
| Separate user, containers | Yes | Yes | Needs root, setuid helpers or a runtime | Not selected: needs privileges or dependencies. `isolation.exchange` and the functions in `sandbox.py` are the extension points |

The comparison and the probes that motivated it are in
[STAGE_0_3_ASSESSMENT.md](STAGE_0_3_ASSESSMENT.md).

### 6.2 What is enforced, and by what

- **Process boundary (all platforms with `fork`/`exec`).** The worker is
  `python -I -S -B` in a new session, with a replaced environment, an empty
  private working directory and closed file descriptors. The protocol is
  one JSON request on stdin and one JSON reply on the worker's original
  stdout. Before importing the plugin, the worker moves that pipe to a
  private descriptor and points fd 1 at stderr, so the plugin's own
  `print`s land in the diagnostics. Nothing in the CLI's memory is reachable.
  pickle and shell commands are never used, and the command line is fixed
  (interpreter, flags, bootstrap, import paths), never built from plugin
  data.
- **Reply validation (parent).** Size cap, text budget (0.3.2), UTF-8, strict JSON (duplicate
  keys, `NaN` and oversized integers rejected), exact protocol shape, a reply
  type matching the request, and finally `validate_result()`. A worker
  that exits non-zero, exits without replying, or replies with garbage
  fails with a bounded, escaped message.
- **Containment.** On timeout, an oversized reply or any parent-side
  error, the worker's whole process group is killed (`SIGKILL`). Its
  working and temporary directories are deleted. The CLI process survives
  every worker failure the tests exercise: exceptions, `os._exit`, `SIGSEGV`,
  memory exhaustion, CPU loops, sleeps, oversized replies, stderr floods,
  and malformed or forged replies.
- **Sequence in the worker, before the plugin is imported** (`worker.main`):
  derive the runtime read allowlist → resource limits → drop all
  capabilities → `PR_SET_NO_NEW_PRIVS` → Landlock → seccomp. A `required`
  plugin runs only if Landlock filesystem **and** TCP rules (ABI ≥ 4), the
  seccomp filter **and** the capability drop all took effect. Otherwise the
  worker replies `sandbox` without importing the plugin and names what is
  missing. A step that fails partway is a `sandbox` error in either mode.
- **Runtime read allowlist (0.3.1).** Derived by the worker from its own
  process, never from installation prefixes (`sandbox.runtime_read_paths`):
  - *required*: the interpreter's isolated `sys.path` (`python -I -S`: the
    standard library and `lib-dynload`), the directory of every shared
    object mapped into the worker (`/proc/self/maps`: libc, the loader,
    libpython, loaded extension modules), and the xxagi package directory.
    Plus, from the parent: the plugin's root and the import path, split by
    `integrity.import_read_paths` (0.3.2). Full read: zip/egg files on the
    path, directories named `site-packages` or `dist-packages`, and this
    interpreter's standard library. Every other directory on the path is
    *listing-only* (Landlock `READ_DIR`), with full read on its regular
    packages (subdirectories with an `__init__` module) and module files.
    Symlinked children, namespace packages and anything else there (`.env`,
    configuration, data) are not granted. Only the first 4,096 entries of
    each such directory are examined.
    A required path that is missing, or can't be determined, is a
    `sandbox` error; nothing required is skipped silently.
  - *optional*: `/dev/urandom` (`os.urandom` falls back to it on some
    builds), `/etc/ld.so.cache`, `/etc/localtime`, `/usr/share/zoneinfo`,
    the C.UTF-8 locale directory. Absent ones are listed by name in the
    worker's `enforcement.optional_absent`.

  Measured on the tested systems: shared-library directories resolve to
  `/usr/lib/x86_64-linux-gnu`, plus `lib-dynload` for the Debian 3.11 and
  3.12 builds. The interpreter binary, `bin/`, `include/`, `share/`,
  `/usr/bin`, `/usr/share/doc` and `/etc` are unreadable.
- **Landlock (Linux).**
  - read-only: the allowlist above, and `--root` with `read_root`;
  - listing only: import-path directories outside `site-packages` (0.3.2);
  - read/write: `ctx.temp_dir`, `ctx.output_dir` (when granted), `/dev/null`;
  - execute: nowhere;
  - TCP connect: approved ports only; TCP bind: nowhere (ABI ≥ 4). Landlock
    has no rule for `listen()`: a socket listening without `bind()` gets a
    kernel-chosen port that `BIND_TCP` does not see, so seccomp denies
    `listen` (0.3.2);
  - signals and abstract UNIX sockets: scoped to the worker (ABI ≥ 6);
  - `ptrace` of processes outside the worker's domain: denied (all ABIs).
- **seccomp-BPF (Linux x86_64, 0.3.1).** A filter assembled in
  `sandbox._seccomp_program`, installed with `SECCOMP_FILTER_FLAG_TSYNC`.
  Denied calls fail with `EACCES` (`PermissionError`), except `clone3`,
  which fails with `ENOSYS` so that glibc creates threads with `clone`:
  - `socket()`: only `AF_INET`/`AF_INET6`, `SOCK_STREAM`, protocol 0 or TCP,
    and only when `network` is granted (Landlock then picks the ports).
    Everything else is denied: UDP, UNIX (pathname and abstract), raw,
    packet, netlink, SCTP, MPTCP.
  - `socketpair()`: only `AF_UNIX` + `SOCK_STREAM`. A datagram pair could
    `sendto()` any pathname socket.
  - `io_uring_setup`/`enter`/`register`: denied, because io_uring can open
    and use sockets without `socket()`.
  - `listen`, `accept`, `accept4`: denied in every mode (0.3.2). Outgoing
    connections are unaffected.
  - `fork`, `vfork`, `clone` without `CLONE_THREAD`: denied.
  - Namespaces (0.3.2): `unshare`, `setns`, and `clone` with any
    `CLONE_NEW*` flag (`NEWNS`, `NEWCGROUP`, `NEWUTS`, `NEWIPC`, `NEWUSER`,
    `NEWPID`, `NEWNET`), even for threads. `CLONE_NEWTIME` can only be
    requested through `unshare` or `clone3`, both unavailable.
  - Signals (0.3.2): `kill`, `tgkill`, `rt_sigqueueinfo` and
    `rt_tgsigqueueinfo` are allowed only when their first argument (the
    target PID or thread-group ID, compared as the kernel's 32-bit `pid_t`)
    is the worker's own PID, which the filter embeds when it is built. That
    also denies `kill(0)` (own process group), `kill(-1)` and
    `kill(-pgid)`. `tgkill` can then name only one of the worker's own
    threads (the kernel checks the thread belongs to the group). `tkill`,
    `pidfd_open`, `pidfd_send_signal` and `pidfd_getfd` are denied, as are
    `fcntl` `F_SETOWN`, `F_SETOWN_EX`, `F_SETSIG` and `ioctl` `FIOSETOWN`,
    `SIOCSPGRP`, `TIOCSPGRP`, which would direct SIGIO/SIGURG at another
    process. Signals the worker sends to itself (`os.kill(os.getpid())`,
    `signal.raise_signal`, `pthread_kill`) work.
  - Other processes (0.3.2 closure): `prlimit64`, `sched_setparam`,
    `sched_setscheduler`, `sched_setaffinity` and `sched_setattr` are
    allowed only when the target PID is 0 or the worker's own PID; reading
    another process's limits with `prlimit64` is denied too.
    `setpriority` only with `PRIO_PROCESS`, and `ioprio_set` only with
    `IOPRIO_WHO_PROCESS`, each for PID 0 or the worker's PID (so the
    process-group and per-user forms are denied). Before, lowering a busy
    victim's `RLIMIT_CPU` made the kernel kill it, as root or as an
    ordinary user, on any Landlock ABI. The worker's other threads can
    change their own settings with PID 0, not with their thread ID.
    `ptrace`, `process_vm_readv`, `process_vm_writev`, `kcmp`,
    `migrate_pages`, `move_pages`, `perf_event_open`, `process_madvise` and
    `process_mrelease` are always denied. Landlock's ptrace scoping
    already refused the ptrace-checked ones; the filter doesn't rely on it.
  - Shared kernel objects (0.3.2 closure): System V shared memory,
    semaphores and message queues, POSIX message queues (`mq_*`) and the
    keyring calls (`add_key`, `request_key`, `keyctl`) are denied.
  - x32 system calls and any non-x86_64 ABI, including `int 0x80` (and so
    the i386 `socketcall` multiplexer): denied.
- **Capabilities (0.3.1).** On Linux x86_64 the worker clears the bounding
  set (UID 0), the ambient set, and the effective, permitted and
  inheritable sets, then reads them back with `capget`. Anything left is a
  `sandbox` error. A UID 0 worker therefore can't raise its hard limits
  (`CAP_SYS_RESOURCE`), use raw sockets (`CAP_NET_RAW`), or bypass file
  permissions (`CAP_DAC_OVERRIDE`). It stays UID 0, so it can still read
  root-owned files *inside* its Landlock allowlist.
- **Resource limits** (§5): applied with `setrlimit` in the worker before
  import. Tested on Linux only.
- **Write meter (parent, 0.3.2).** Until the worker process has exited
  (since the closure, also after it has closed its stdout and stderr), the
  parent walks `ctx.temp_dir` and `ctx.output_dir` (no symlinks followed,
  bounded by the entry limit), stats the regular files in `/proc/<pid>/fd`
  that have no name left, and adds the shared mappings of deleted files
  listed in `/proc/<pid>/maps` that no open file already covers: their
  allocated size where `/proc/<pid>/map_files` can be read (root),
  otherwise their mapped length. A directory it can't read or measure (a
  path longer than `PATH_MAX`, for example), or an fd table or memory map
  it can't read from a live worker (for example after
  `prctl(PR_SET_DUMPABLE, 0)` with a non-root parent), fails the run as a
  `crash`, never as a plugin exception. After the worker exits, its
  directories are removed even if the plugin made them unreadable or
  nested them thousands of levels deep: removal is iterative and
  descriptor-relative (`isolation._remove_tree`), with no recursion and
  no path longer than one name.

### 6.3 What is *not* enforced

- **Network, even with full enforcement:** a plugin with `network`
  can send any data to the approved TCP ports, and **hostnames can't be
  resolved** (DNS uses UDP, and `/etc/resolv.conf` and `/etc/hosts` aren't
  readable). Connect by IP address. Without `network`, no socket can be
  created at all, except AF_UNIX stream socketpairs (connected to each
  other, not to anything outside the worker). This is enforced, but it isn't a guarantee
  against kernel bugs or a channel this filter doesn't cover. Covert
  channels through shared files in granted directories or timing are out
  of scope.
- **The seccomp filter exists only for x86_64.** On other architectures
  (aarch64 included), `required` plugins are refused. With `--best-effort`
  they run **without** the transport filter, process filter or capability
  drop: UDP and UNIX sockets are then open, as in 0.3.
- **Import path (0.3.2):** `site-packages` and `dist-packages` directories
  stay fully readable, including other installed packages and anything
  else stored there. In other import-path directories, the names of all
  entries (recursively) can be listed, and every file inside a regular
  package directory is readable, not only its modules. The shared-library
  directories (for example the whole of `/usr/lib/x86_64-linux-gnu`) are
  readable too.
- **Total writes are sampled, not a quota.** A worker can exceed the
  256 MiB limit by what it writes between two samples, and what it wrote
  to `ctx.output_dir` before being killed stays there (temp storage is
  deleted). Measured on the test machine (page-cache writes): up to
  343 MiB before the kill. Deleting pre-existing files in the output
  directory offsets growth. memfd and `O_TMPFILE` files count toward the
  limit even though they are memory or never get a name. A deleted file
  held only by a mapping is charged its maximum possible size where the
  CLI can't measure it (non-root): four such files, however small, reach
  the limit and the worker is killed. Libraries replaced on disk while a
  worker runs would count the same way. The charge assumes that a file's
  allocated blocks don't exceed its size plus 1 MiB of metadata, which
  holds on ext4 (tested) and is unverified on copy-on-write or
  compressed file systems. See
  [STAGE_0_3_2_F5_REMEDIATION_REPORT.md](STAGE_0_3_2_F5_REMEDIATION_REPORT.md).
- **Signals and other processes:** the signal-sending calls and the calls
  that change another process by PID (above) are filtered by target, and
  only on Linux x86_64. Signals the kernel itself generates for the
  worker's own actions (`SIGCHLD` to the parent when it exits, `SIGPIPE`
  to itself) are unaffected. A plugin can still *read* some information
  about other processes, such as their nice value or CPU affinity
  (`getpriority`, `sched_getaffinity`), and can compete with them for CPU
  and disk bandwidth within its own limits. The filter is a deny list of
  calls known to act on another process: a call it doesn't name (for
  example one added by a newer kernel) is allowed, and its effect then
  depends on the kernel's own permission checks and Landlock.
- **Reply memory:** the text budget bounds the decoded text and parsed
  strings by width, but per-object overhead, the parser's intermediate
  buffers and other allocations are only measured, not capped.
- Side channels, timing and CPU contention aren't addressed.
- On **macOS** (untested) and on Linux without Landlock or seccomp, only
  the protections that could be established apply, and only with
  `--best-effort`.
  **Windows** isn't supported for plugins: `resource` and process groups
  are POSIX-only.
- Kernel bugs in Landlock or seccomp are out of scope.
- The worker remains UID 0 when the CLI runs as root (only its capabilities
  are dropped). Running as root was evaluated and is not refused: Landlock
  confines files regardless of UID, seccomp confines sockets and
  processes regardless of UID, and the capability drop removes what made
  root different (raising limits, raw sockets, DAC override). Running as a
  normal user remains the recommendation.
- **Consequence of the capability drop for root:** without
  `CAP_DAC_OVERRIDE` and `CAP_DAC_READ_SEARCH`, a root-run worker reaches
  only what UID 0 can reach through ordinary permissions. A plugin, import
  path, `--root` or output directory inside another user's private directory
  (for example a checkout under a `0750` home directory) makes the worker
  refuse to start: `required path '…' unavailable: Permission denied`
  (exit 3, fail-closed). This was found by the CI security-verification
  workflow, whose root job runs from a root-owned copy for that reason.

## 7. Identity and integrity

**What is hashed.** `integrity.fingerprint` walks the plugin root (the
top-level package directory, or the single module file), plus the manifest
when it sits outside that root. For every entry, excluding `__pycache__`, it
records `(type, path relative to the root, sha256 of the contents)`. For a
symlink it records the link target instead. It sorts the records, and
hashes them with the domain prefix `xxagi-fingerprint-v1`. A file added,
removed, renamed or changed, including stale `.pyc` files next to sources,
changes the fingerprint.

**Trust anchor.** The fingerprint the user approved, stored in
`plugins.json`, which must be owned by the user and not group- or
other-writable. Nothing else is trusted: not the manifest, not package
metadata, not `RECORD` files.

**What it does not prove.** An unsigned hash proves only that the files
match what you approved earlier. It doesn't say who wrote them or whether
they're safe. Signatures were considered and rejected for this stage:
verifying them needs a key distribution and revocation design, plus a
crypto dependency or hand-written verification code, which this project
can't maintain responsibly. Approving a plugin is a decision about the
files you inspected.

**Not covered:** dependencies of the plugin outside its root (other
packages it imports are readable but not pinned), the Python interpreter,
and XX-AGI itself.

## 8. Residual risks

| Risk | Impact | Status |
|---|---|---|
| UDP / UNIX sockets (0.3) | Exfiltration over UDP or local UNIX sockets | **Closed in 0.3.1** on Linux x86_64 (seccomp). Still open with `--best-effort` on other architectures |
| Whole import path readable | A plugin could read every file in every import-path directory, such as `.env` next to code on `PYTHONPATH` | **Reduced in 0.3.2**: outside `site-packages`/`dist-packages` and the standard library, only packages and module files are readable, the rest only listable. `site-packages` stays readable (dependencies) |
| `listen()` without `bind()` (0.3.1) | With `network`, a plugin could accept inbound TCP connections on a kernel-chosen port | **Closed in 0.3.2**: `listen`, `accept`, `accept4` denied by seccomp |
| Namespaces (0.3.1) | A plugin could create user, network and other namespaces (and enter them with `setns`) where the kernel allows it, widening the kernel attack surface | **Closed in 0.3.2**: `unshare`, `setns`, `CLONE_NEW*` denied by seccomp |
| No total disk limit (0.3.1) | 64 MiB per file only; any number of files | **Reduced in 0.3.2**: 256 MiB / 10,000 entries, sampled; overshoot measured up to 343 MiB |
| Interpreter prefix readable (0.3) | All of `/usr` readable for a distribution Python | **Closed in 0.3.1**: derived allowlist |
| Shared-library directories readable | e.g. all of `/usr/lib/x86_64-linux-gnu` | Accepted: extension modules load libraries from there after the sandbox is up |
| Dependencies not fingerprinted | A changed dependency changes plugin behaviour without invalidating the approval | Accepted; pin dependencies at install |
| Time-of-check/time-of-use between hashing and the worker's import | Someone who can write the plugin's files during the call could swap code. Requires write access to site-packages, which already defeats the model | Accepted; documented |
| Root workers (0.3) | Kept every capability; could raise hard limits where `CAP_SYS_RESOURCE` exists, and could fork | **Closed in 0.3.1** on Linux x86_64: capabilities dropped and verified, process creation denied by seccomp. The bypass itself couldn't be reproduced in the test container, which lacks `CAP_SYS_RESOURCE`; the drop is verified with `capget` |
| `RLIMIT_NPROC` under `--best-effort` without seccomp | Ignored for root; blocks threads for others | Documented |
| Signals to other processes on Landlock ABI 4–5 (0.3.1) | On kernels 6.7–6.11, a plugin could signal other processes of the same user | **Closed in 0.3.2** on Linux x86_64: seccomp target check, verified with the ruleset forced to ABI 5 against 10 signal vectors. Open with `--best-effort` on other architectures |
| `prlimit64` on other processes (0.3.2, F1) | A plugin lowered another same-user process's `RLIMIT_CPU` and the kernel killed it; it could also shrink the CLI's own limits. As root: every root process | **Closed in the 0.3.2 closure**: PID 0 or self only; verified against busy victims with the ruleset at ABI 5 and as offered |
| Scheduling of other processes (0.3.2, F3) | A non-root plugin could renice, pin, `SCHED_IDLE` or I/O-idle other processes of the user | **Closed in the 0.3.2 closure**: PID 0 or self only, single-process forms only |
| Shared System V IPC, POSIX message queues, keyrings | Data shared with other processes of the user, not mediated by Landlock | **Closed in the 0.3.2 closure**: denied |
| Writes after the worker closes its pipes (0.3.2, F2) | No sampling until exit: 19.9 GiB written against the 256 MiB limit in 8 s | **Closed in the 0.3.2 closure**: sampled until the process exits; overshoot as for any fast writer |
| Shared mappings of deleted files (0.3.2, F5) | 1.5 GB written through mappings, unseen by the meter | **Reduced in the 0.3.2 closure**: counted from `/proc/<pid>/maps`; mapped length as non-root |
| F5 residual and hidden holders (F5 remediation) | Deleted files kept by small shared mappings (non-root: 1.8 GiB measured), private mappings (600 MiB, root and non-root), descriptors in flight (600 MiB), Landlock domains (2.4 GiB), `fallocate` KEEP_SIZE (2 GiB in one call) | **Reduced** (verification pending): every mapped deleted file counted (conservative charge where unmeasurable); the other holders denied by seccomp. **The F5 change alone measured only the main thread** (F-1, next row). The limit is still sampled, not a quota |
| Holders the main thread doesn't show (review F-1, F-2) | Main thread exits (`SYS_exit`) while another thread holds deleted files: 480 MiB against 256 MiB until the timeout, root and non-root. A thread without `CLONE_FILES` keeps descriptors only in its own table | **Remediated on branch `security-f1-thread-aware-meter`** (verification pending): every task under `/proc/<pid>/task` measured; read errors excused only for a task that has finished or released its address space; more than 256 threads fails the run. Still sampled, not a quota |
| Deep directory trees (0.3.2, F4) | Cleanup failed (temp storage leaked) on Python ≤ 3.12; measuring errors were blamed on the plugin | **Closed in the 0.3.2 closure**: iterative descriptor-relative removal; unmeasurable trees fail the run as `crash` |
| Parent memory parsing a hostile reply | 0.3: up to 491 MB and 12.5 s (measured from the receive buffer). 0.3.1: every measured hostile 64 MiB reply is rejected before parsing, with a peak of at most 251 MB and 2.1 s (4.1 M strings followed by integers), and 134–201 MB for the others. The floor is about 2 × 64 MiB (received bytes + decoded text) | Reduced; a streaming parser was rejected (much slower for valid replies, or a dependency) |
| Wide characters in an accepted reply (0.3.1) | One astral character made a 64 MiB reply decode to UCS-4 text: 537 MB peak (8.0×) for a reply 0.3.1 accepted | **Reduced in 0.3.2**: text budget before decoding. That reply is now rejected at 67 MB; accepted replies measured at ≤ 319 MB with `tracemalloc` (a 64 MiB ASCII reply with one `\u4e00` escape; 268 MB for the largest accepted reply with an emoji). Not a strict ceiling |
| Concurrent CLI invocations | Failure counts in `plugin_state.json` may lose updates. Writes are atomic, so the file stays valid | Documented |
| Exception messages chosen by the plugin | Clipped and terminal-escaped, but could contain misleading text | Documented |
| `--best-effort` | No filesystem or network restriction at all | Opt-in per plugin; shown in `inspect` |
| Startup cost | 0.41 s per plugin invocation (describe + run, CPython 3.13) against 0.10 s for a built-in, median of 10, re-measured for 0.3.1: the seccomp filter, capability drop and derived allowlist did not change it measurably | Accepted |
