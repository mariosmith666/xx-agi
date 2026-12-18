# XX-AGI Security Model (Stage 0.2.2.1)

This document states what XX-AGI does and does not protect against. It
is not a claim that the project is secure against malicious code. It is
**not sandboxed** and **not production-ready**.

## 1. What the process can do

| Capability | Built-in agents | Trusted plugins |
|---|---|---|
| Read files | Researcher only, under `--root`, regular files ≤ 2 MB | Anything the user can read |
| Write or modify files | No | Anything the user can write |
| Run shell commands or subprocesses | No | Yes |
| Network access | No | Yes |
| Background execution | No | Yes (threads, processes) |
| Modify XX-AGI itself | No | Yes (monkeypatching at import) |
| Privilege escalation | No (runs as the invoking user) | No more than any code the user runs |

The built-in agents use only the Python standard library. They don't open
sockets, spawn processes or write files. Nothing runs in the background and
nothing persists between invocations.

## 2. Plugin trust policy

**A Python plugin executes with the full permissions of the process that
loads it.** Loading through `importlib.metadata` entry points gives no
isolation of any kind. XX-AGI doesn't try to sandbox plugins in-process,
because no in-process Python sandbox is reliable.

Policy, as implemented in `src/xxagi/registry.py`:

1. **Discovery does not execute code.** Plugins (entry points in the
   `xxagi.agents` group) are listed from installed-package metadata without
   being imported.
2. **Default deny.** A plugin is imported only if its entry-point name is in
   the `XXAGI_TRUSTED_PLUGINS` environment variable (comma-separated). All
   other plugins are listed by `xx plugins` as `untrusted` and never imported.
3. **Built-ins can't be replaced.** A plugin whose name matches a built-in
   agent is rejected and never imported, even if trusted.
4. **Ambiguous names are refused.** If more than one installed entry point
   uses the same name, none of them is loaded.
5. **Validated interface.** After import, the object must be an `Agent`
   subclass with a valid `name` that equals its entry-point name, a string
   `description`, an implemented `run()`, and an `options` dict of `Option`
   objects. Anything else is rejected.
6. **Failures are contained to the plugin.** Import errors (including
   `SystemExit`), validation errors, constructor errors, exceptions in
   `run()`, and results that break the contract are reported with the agent
   name. Built-in agents keep working. A trusted plugin that fails to load
   produces a warning on every invocation.
7. **Output is treated as untrusted.** Plugin descriptions, warnings and
   error text are escaped before printing (see §4).

What "trusted" means: you've decided to run that package's code as
yourself. Only trust plugins you'd be willing to run as a standalone
script.

What the policy does **not** protect against:

- A trusted plugin doing anything harmful. It's ordinary code with your
  permissions.
- Name substitution: trust is keyed by entry-point name. If the trusted
  package is uninstalled and another package that provides the same name is
  installed, the new package is loaded. Pinning to a distribution name or
  hash is future work. Python 3.9 doesn't expose `EntryPoint.dist`.
- Code that runs at *install* time (`pip install` of a malicious package).

**Future security requirement (not in Stage 0.2):** run untrusted plugins in
a separate OS process with reduced privileges (separate user, seccomp,
container or similar) and a narrow, serialized request/response protocol.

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
- **This is resource protection, not isolation.** A trusted plugin runs
  in-process with full user permissions. It can allocate any amount of
  memory, or change its data from another thread after validation, before
  the CLI ever sees it. The validator detects a container changing size
  during the walk, and `dumps` re-validates and catches type errors raised
  during serialization, but neither is a guarantee against deliberate
  concurrent mutation by trusted code.
