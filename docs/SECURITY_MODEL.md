# XX-AGI Security Model (Stage 0.3)

This document states what XX-AGI does and does not protect against, and
which mechanism enforces each protection. It is **not production-ready**.
The plugin isolation described in §6 is real and kernel-enforced **only on
Linux with Landlock**. Everywhere else, a plugin either doesn't run or, if
you explicitly accept it with `--best-effort`, runs without filesystem or
network restriction.

## 1. What code can do

| Capability | Built-in agents (in-process) | Trusted plugin, Linux + Landlock ≥ ABI 4 (default `required`) | Trusted plugin, `--best-effort` without Landlock |
|---|---|---|---|
| Read files | Researcher only, under `--root`, regular files ≤ 2 MB | Python installation, plugin import path, system library dirs, own files; `--root` only with `read_root` | Anything the user can read |
| Write or modify files | No | Only `ctx.temp_dir` (`temp_storage`) and the approved `ctx.output_dir` (`write_output`) | Anything the user can write |
| Execute programs | No | No: execute is denied on every path; `RLIMIT_NPROC=0` for non-root | Yes, unless `RLIMIT_NPROC=0` stops it (non-root only) |
| TCP | No | Connect only to approved ports with `network`; bind always denied | Yes |
| UDP, pathname UNIX sockets | No | **Not restricted** (Landlock doesn't cover them; see §8) | Yes |
| Signal other processes, abstract UNIX sockets | No | Denied on Landlock ABI ≥ 6; allowed on ABI 4–5 | Yes |
| See environment variables | n/a | Only `PATH`, `LC_ALL`, `HOME`, `TMPDIR` | Same (the environment is replaced in either case) |
| Affect the CLI process (monkeypatching, stdout, exit status) | n/a (it *is* the CLI) | No: separate process, JSON protocol, re-validated in the parent | No (process separation doesn't depend on Landlock) |
| CPU time, memory, file size, open files | Bounded by the limits in §5 | Wall and CPU time `--timeout`; address space `--memory-mb`; 64 open files; no core dumps | Same |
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
| File size | 0 unless `temp_storage` or `write_output` is granted | `RLIMIT_FSIZE` |
| New processes | 0 (ignored by the kernel for root) | `RLIMIT_NPROC` |
| Request (task + options) | 48 MiB | `worker.MAX_REQUEST_BYTES` |
| Response | 64 MiB; larger kills the worker (`agent_protocol`) | `isolation.MAX_RESPONSE_BYTES` |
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
| Subprocess + rlimits + Landlock | Yes | Yes (kernel) | Linux ≥ 5.13 (filesystem), ≥ 6.7 (TCP) | **Selected**: stdlib-only via `ctypes`, no privileges, no new dependencies |
| Separate user, seccomp, namespaces, containers | Yes | Yes | Needs root, setuid helpers, libseccomp or a runtime | Not selected: needs privileges or dependencies. `isolation.exchange` and `sandbox.apply_landlock` are the extension points |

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
- **Reply validation (parent).** Size cap, UTF-8, strict JSON (duplicate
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
- **Landlock (Linux).** Before the plugin is imported, the worker applies
  `PR_SET_NO_NEW_PRIVS` and a Landlock ruleset:
  - read-only: Python prefix, plugin import path, `SYSTEM_READ_PATHS`
    (`/usr/lib*`, `/lib*`, `/usr/local/lib`, zoneinfo, locale data,
    `ld.so.cache`, `localtime`), the plugin's root, and `--root` with
    `read_root`;
  - read/write: `ctx.temp_dir`, `ctx.output_dir` (when granted), `/dev/null`;
  - execute: nowhere;
  - TCP connect: approved ports only; TCP bind: nowhere (ABI ≥ 4);
  - signals and abstract UNIX sockets: scoped to the worker (ABI ≥ 6).

  The ruleset can't be removed by the plugin. A `required` plugin runs only
  if both filesystem and network rules took effect (ABI ≥ 4). Otherwise the
  worker replies `sandbox` without importing it.
- **Resource limits** (§5): applied with `setrlimit` in the worker before
  import. Tested on Linux only.

### 6.3 What is *not* enforced

- No isolation of UDP or pathname UNIX sockets. A plugin with no
  capabilities can still send UDP datagrams, for example DNS queries, and
  connect to a UNIX socket it can reach by path. Landlock has no rule type
  for these.
- Everything on the plugin import path is readable, including other
  installed packages. If your site-packages contains secrets, a plugin can
  read them.
- Side channels, timing and CPU contention aren't addressed.
- On **macOS** (untested) and on Linux without Landlock, only the process
  boundary and resource limits apply, and only with `--best-effort`.
  **Windows** isn't supported for plugins: `resource` and process groups
  are POSIX-only.
- Kernel bugs in Landlock are out of scope.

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
| UDP / pathname UNIX sockets unrestricted | Data exfiltration over UDP (for example DNS) by a trusted plugin | Not mitigable with Landlock; documented |
| Whole import path readable | A plugin can read other installed packages' files | Accepted: needed to run Python |
| Dependencies not fingerprinted | A changed dependency changes plugin behaviour without invalidating the approval | Accepted; pin dependencies at install |
| Time-of-check/time-of-use between hashing and the worker's import | Someone who can write the plugin's files during the call could swap code. Requires write access to site-packages, which already defeats the model | Accepted; documented |
| `RLIMIT_NPROC` ignored for root | Under root without Landlock (`--best-effort`), a plugin can spawn processes. With Landlock, execute is still denied | Run as a normal user |
| Signal scoping requires ABI ≥ 6 | On kernels 6.7–6.11, a plugin can signal other processes of the same user | Documented; check `xx plugins inspect` |
| Parent memory parsing a hostile reply | Measured: a 64 MiB reply of small integers peaks at 356 MB in the parent and takes 14.5 s to parse; 64 MiB of short strings peaks at 210 MB (0.4 s). Bounded, not small | Accepted for 0.3; a streaming parser would need a dependency or custom code |
| Concurrent CLI invocations | Failure counts in `plugin_state.json` may lose updates. Writes are atomic, so the file stays valid | Documented |
| Exception messages chosen by the plugin | Clipped and terminal-escaped, but could contain misleading text | Documented |
| `--best-effort` | No filesystem or network restriction at all | Opt-in per plugin; shown in `inspect` |
| Startup cost | About 0.4 s per plugin invocation (describe + run) against 0.1 s for a built-in, measured median of 10 | Accepted |
