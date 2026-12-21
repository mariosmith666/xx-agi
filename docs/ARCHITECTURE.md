# XX-AGI Architecture (Stage 0.3.2)

## Layout

```
src/xxagi/
  __init__.py        version
  __main__.py        `python -m xxagi`
  cli.py             argument parsing, input reading, pipeline loop, output, exit codes
  agent.py           contract: Agent, Result, Context, errors, validate_result()
  options.py         declared options (IntOption, ChoiceOption) and -o validation
  registry.py        built-ins + plugin trust checks, registration, execution, quarantine
  plugin_config.py   config dir; trust file, state file, audit log (strict, owner-checked)
  plugin_admin.py    `xx plugins inspect|trust|disable|revoke|reset`
  integrity.py       entry-point parsing, locate without import, manifest, fingerprint
  capabilities.py    capability names, descriptions and how each is enforced
  isolation.py       parent side of the worker: spawn, I/O loop, limits, reply parsing
  worker.py          child side: rlimits, Landlock, import, describe/run, JSON reply
  sandbox.py         worker confinement: rlimits, capability drop, runtime read allowlist,
                     Landlock and the x86_64 seccomp filter (ctypes system calls)
  fs.py              bounded, symlink-aware discovery and safe file reads
  sanitize.py        escaping of untrusted text before printing
  strictjson.py      strict, size-bounded JSON validation and serialization (no default= hook)
  agents/
    __init__.py      BUILTIN_AGENTS
    researcher.py    keyword search over files under --root
    analyst.py       text and number statistics
tests/               331 unittest tests (standard library only)
scripts/release_check.sh
```

No runtime dependencies. Python 3.9+.

## Execution flow

```
xx run|pipe ...
  └─ cli.main
       ├─ registry.load_registry()      built-ins; plugin metadata and static checks
       │                                (trust file, manifest, fingerprint); no import
       ├─ resolve every agent name      unknown, untrusted or rejected → exit 2
       ├─ registry.ensure(name)         plugins only: `describe` in a sandboxed worker
       │                                failure → exit 3 (agent_init, ...)
       ├─ options.parse_pairs/resolve   every -o key must be declared by an agent
       │                                in the chain; values validated → exit 2
       ├─ registry.instantiate          constructor errors → exit 3 (agent_init)
       ├─ read input                    args, or stdin (bytes, UTF-8 with replacement), ≤ 10 MB
       └─ for each agent, sequentially:
            ctx.options = raw -o strings + this agent's validated options
            result = agent.run(task, ctx)     built-in: in-process
                                             plugin: registry.execute → worker (below)
              AgentError            → exit 2
              other exception       → exit 3 (agent_exception)
            validate_result()       → exit 3 (agent_contract) on violation
            print result.warnings to stderr
            ok=False                → stop, exit 1
            empty output mid-chain  → stop, exit 1
            task = result.output
```

There's no parallelism, retrying or scheduling. The only persistent state
is the plugin configuration directory ([PLUGINS.md](PLUGINS.md) §3).

## Plugin execution (since 0.3)

```
load_registry()                               parent, no plugin code
  for each entry point in group xxagi.agents:
    name valid, unique, not a built-in?       else rejected
    trust record "trusted"?                   else untrusted / disabled
    integrity.inspect_files                   locate via PathFinder (no import),
                                              manifest, fingerprint
    verify against record                     entry point, distribution,
                                              fingerprint, grants == declared,
                                              not quarantined → trusted
ensure(name)        (first use)               worker op "describe"
    → Agent class rebuilt in the parent from the reply (name, description,
      IntOption/ChoiceOption specs); its run() delegates to execute()
execute(name, task, ctx)
    _recheck                                  re-read trust + state, re-hash;
                                              any change → agent_blocked
    prepare context                           root (read_root), temp dir
                                              (temp_storage), output_dir
                                              (write_output), own options only
    isolation.exchange(request)               worker op "run"
    validate_result() in the parent
    _record                                   failure count / quarantine / reset
```

**Worker command.** Fixed argv, never built from plugin data:
`sys.executable -I -S -B -X utf8 -X pycache_prefix=<private> -c <bootstrap> <import paths...>`.
The environment is replaced (`PATH`, `LC_ALL`, `HOME`, `TMPDIR`), the working
directory is a fresh private directory, `start_new_session=True`, and
`close_fds=True`.

**Worker sequence** (`worker.main`):

1. Move the stdout pipe to a private fd and point fd 1 at stderr.
2. Read one request (≤ 48 MiB) from stdin and parse it strictly.
3. Derive the runtime read allowlist from this process
   (`sandbox.runtime_read_paths`: isolated `sys.path`, directories of mapped
   shared objects, the xxagi package; optional time zone, locale,
   `/dev/urandom`, loader cache).
4. Apply `setrlimit` (CPU, address space, open files, core, file size;
   `RLIMIT_NPROC=0` only where the seccomp filter is unavailable).
5. Drop every capability and verify with `capget`
   (`sandbox.drop_capabilities`).
6. `PR_SET_NO_NEW_PRIVS`, then Landlock (`sandbox.apply_landlock`; a missing
   required path is an error), then the seccomp filter
   (`sandbox.apply_seccomp`).
7. If enforcement is `required` and any of Landlock filesystem rules,
   Landlock TCP rules, seccomp or the capability drop isn't in effect,
   reply `sandbox`, naming what is missing, and exit **before importing the
   plugin**. Any step that fails partway is a `sandbox` error in either mode.
8. Import `module`, get `attr`, validate the interface, instantiate.
9. `describe`: reply name, description and option specs. `run`: call
   `run(task, ctx)`, validate the result, reply it.
10. Write the reply and `os._exit(0)`.

The parent's request carries only the plugin import path, the plugin root
and the granted directories. Since 0.3.1 it no longer sends interpreter
prefixes or `/usr/lib`. Since 0.3.2 import-path directories outside
`site-packages`/`dist-packages` and the standard library are sent as
listing-only (`sandbox.list`), with their packages and module files in
`sandbox.read` (`integrity.import_read_paths`). The worker's `enforcement`
report includes `landlock_abi`, `filesystem`, `network`, `scoped`,
`seccomp`, `signals_self_only`, `other_processes_unchangeable`,
`shared_ipc_denied`, `namespaces_denied`, `listen_denied`,
`signals`, `capabilities_dropped`, `read_rules`, `list_rules`,
`optional_absent` and the `rlimits`.

**Protocol 1.** UTF-8 JSON, one document each way.

```
request:  {"protocol": 1, "op": "describe"|"run",
           "plugin": {"name", "module", "attr"},
           "limits": {"timeout_seconds", "memory_mb"},
           "sandbox": {"read": [...], "list": [...], "write": [...], "network_ports": [...]|null, "required": bool},
           "context": {"root", "temp_dir", "output_dir", "options": {...}},
           "task": "..."}
reply ok: {"protocol": 1, "ok": true, "enforcement": {...},
           "describe": {"name", "description", "options": {...}}      # op describe
           | "result": {"output", "data", "ok", "warnings"}}          # op run
reply err:{"protocol": 1, "ok": false, "enforcement": {...},
           "error": {"kind": request|sandbox|import|interface|init|agent_error|exception|contract,
                     "message": "..."}}
```

The parent rejects replies over 64 MiB (and kills the worker as soon as the
limit is crossed). Since 0.3.2 it also rejects, before decoding, a reply
whose length times its widest possible character width exceeds 128 MiB
(`isolation.text_width`, `MAX_REPLY_TEXT_BYTES`). While the worker runs it
samples the total size of the writable directories (`isolation._WriteMeter`,
see SECURITY_MODEL.md §5). It decodes the receive buffer directly and frees it,
without copying it (`isolation._decode_and_parse`, since 0.3.1). Before
parsing, `isolation.structure_count` counts `,` `[` `{` outside string
literals in linear time, and rejects more than
`MAX_REPLY_STRUCTURE` (2 × `strictjson.MAX_NODES` + 65,536), or more than
twice that many strings, so no Python objects are built for a hostile
reply. Then strict parsing rejects invalid UTF-8, duplicate keys, `NaN`,
integers over 1,300 digits, unknown or missing keys, a reply for a
different op, and unknown error kinds. Worker stderr is kept as
diagnostics (≤ 64 KiB) and shown only with `--debug`.

**Error mapping.** Worker `import`/`interface` → `agent_init`; `request` →
`agent_protocol`; `agent_error` → `AgentError` (exit 2); `init`,
`exception`, `contract`, `sandbox` keep their names. Parent-side:
`timeout`, `crash` (non-zero exit, signal named), `protocol` (no or bad
reply), `unavailable` (worker couldn't start), `blocked` (execution
recheck failed). Each becomes `AgentFailure(kind)` → JSON `agent_<kind>`,
exit 3.

**Extension point.** `isolation.exchange` owns the process boundary, and
the functions in `sandbox.py` own in-worker confinement. A filter for
another architecture, a separate user or a container runtime can be added
there without changing the protocol, registry or CLI. A seccomp filter for
a new architecture needs that architecture's system call numbers, an
`AUDIT_ARCH_*` check, and the enforcement tests run on that architecture.

## Agent contract

```python
class MyAgent(Agent):
    name = "myagent"            # ^[a-z][a-z0-9_-]{0,31}$
    description = "One line."   # str
    options = {"n": IntOption(default=5, minimum=1, maximum=100, doc="...")}

    def run(self, task: str, ctx: Context) -> Result:
        n = self.option(ctx, "n")          # validated, default applied
        return Result(output="...", data={...}, ok=True, warnings=[])
```

| Field | Type | Meaning |
|---|---|---|
| `Result.output` | `str` (≤ 10M chars, valid Unicode) | Human-readable output; the input to the next agent |
| `Result.data` | `dict`, strict JSON (see below) | Structured output for `--json` |
| `Result.ok` | `bool` | `False`: ran correctly but found nothing; stops the pipeline (exit 1) |
| `Result.warnings` | `list[str]` | Printed (escaped) to stderr as `xx: warning: <agent>: ...` |

`run()` must return an instance of `Result` itself, not a subclass. Every
field must have the exact built-in type listed above.

**Strict JSON** (`src/xxagi/strictjson.py`, since 0.2.1): `data` and
`warnings` may contain only exact `dict` (with `str` keys), `list`, `tuple`,
`str` (no lone surrogates), `int` (≤ 4096 bits), finite `float`, `bool` and
`None`. Nesting is limited to 64 levels and the total to 1,000,000 values,
with no reference cycles. Subclasses (`str` subclasses, `IntEnum`,
`OrderedDict`, ...) and every other type are rejected. Nothing is converted:
there's no `default=str`. Validation never calls a method or property of the
checked values, so agent code can't run, or crash the CLI, during validation
or serialization. A violation is an `agent_contract` failure naming the exact
location, e.g. `Result.data['a'][0]['b']: unsupported type set`.

**Size bound** (since 0.2.2): each of `data` and `warnings` must fit in
`strictjson.MAX_JSON_BYTES` (16 MiB), measured as compact UTF-8 JSON. Every
string and key is counted, at every nesting level, and shared references
count once per occurrence. The validator walks one value at a time from a
stack of iterators, so it uses memory proportional to nesting depth (≤ 64),
not to container size. It stops at the first limit crossed. Integer decimal
length is calculated exactly using bounded integer arithmetic, without
converting the integer to text. `dumps()` also validates its formatting
options before creating the encoder: indentation per nesting level is at most
8 spaces (integer form) or 8 JSON-whitespace characters (string form), separators must be a comma/colon followed by
at most 4 JSON-whitespace characters, `sort_keys` must be an exact bool, and
`max_bytes` must be a positive exact integer no greater than 16 MiB. Error
messages:

| Cause | Message (after `not strict JSON: `) |
|---|---|
| One string too large | `<path>: string exceeds the 16777216-byte UTF-8 limit` |
| One dict key too large | `<container path>: dict key exceeds the 16777216-byte UTF-8 limit` |
| Whole value too large | `Result.data: JSON size exceeds the 16777216-byte limit (reached at <path>)` |
| Too many values | `Result.data: more than 1000000 values` |

Errors: raise `AgentError` (or `ConfigError`) for bad input (exit 2). Any
other exception is reported as an agent failure (exit 3). `--debug` prints
the traceback.

Options: an agent gets validated values (defaults filled in) only for the
options it declares in `options`. Other `-o` keys in the same pipeline appear
in `ctx.options` as raw strings. An `-o` key that no agent in the chain
declares is rejected.
`Agent.option(ctx, key)` validates the value whether it came from the CLI
(string) or from a direct Python call (int or string).

## Built-in agents

| Agent | Input | Options | `data` keys |
|---|---|---|---|
| `researcher` | search terms, all required, case-insensitive (casefold) | `limit` int 1..10000 (50); `symlinks` `skip`\|`inside` (`skip`) | `hits[{path,line,text}]`, `files_scanned`, `truncated`, `size_capped`, `limit`, `skipped{reason:n}`, `errors[{path,error}]`, `errors_total` |
| `analyst` | any text | `top` int 0..1000 (10); 0 disables the term list | `lines`, `words`, `unique_terms`, `top_terms[[term,n]]`, `numbers{count,min,max,mean,median,stdev}`, plus `non_finite_skipped` and `numbers_truncated` when relevant |

`truncated` is `true` when the `limit` was reached, or when the Researcher
stopped at its data budget. More matches *may* exist. `size_capped` (since
0.2.2) is `true` only in the second case: hit data (paths and text) reached
¾ of the JSON limit (12 MiB), so `Result.data` always passes validation.
A warning is printed when that happens.

Analyst `numbers` are ASCII decimal literals (`-?[0-9]+(\.[0-9]+)?`) that
aren't part of a word or dotted version. A statistic that overflows the
float range is `null`, with a warning.

## Output

- Text mode: the last agent's `output` on stdout, with warnings and errors on stderr.
- `--json`, success: one step object `{agent, ok, output, data, warnings}`
  for `run`, or a list of them for `pipe`.
- `--json`, stopped with no result (exit 1): the steps that ran, in the
  success shape. The last step has `"ok": false`, or empty `output`.
- `--json`, error: `{"ok": false, "error": {"type", "agent", "message"}, "steps": [...]}`,
  where `type` is `usage`, `config`, `agent_init`, `agent_exception`,
  `agent_contract`, `agent_timeout`, `agent_crash`, `agent_protocol`,
  `agent_sandbox`, `agent_unavailable`, `agent_blocked` (the last six since
  0.3, plugins only), `serialization` or `os_error`, and `steps` holds the
  steps completed before the error.
- JSON is always fully serialized, and strictly re-validated, before anything
  is written. If an agent mutates already-validated data so that it's no
  longer strict JSON, the result is a `serialization` error (exit 3) and
  stdout holds only that error document.
- The whole document is limited to 16 MiB (0.2.2). It's checked first by
  compact size, then while serializing, where output stops as soon as it
  would pass the limit. Too large → `serialization` error (exit 3) with the
  message `JSON output rejected: $: … exceeds the 16777216-byte limit; reduce
  the output (e.g. a lower -o limit) or use text mode`.
- If the completed steps themselves are too large to include in an error
  document, `steps` is `[]` and `steps_omitted` gives the reason.
- Agent-supplied exception text is clipped to 2,000 characters.

Exit codes: `0` ok, `1` no result or empty intermediate output, `2` usage or
configuration error, `3` agent failure or OS error, `130` interrupted,
`141` output pipe closed by the reader.

## Changes from Stage 0.1 and why

| Change | Reason (finding) |
|---|---|
| `options.py`, `Agent.options`, `Agent.option()` | Options were unvalidated `int()` calls; typos were silently ignored (A, B) |
| `registry.py` split out of `agent.py`, default-deny trust | Any installed plugin was imported automatically, and one bad plugin broke every command (C) |
| `_entry_points()` shim | `entry_points(group=...)` raised `TypeError` on Python 3.9 (D) |
| `fs.py` with a custom walker | `os.walk` + `open()` followed file symlinks outside the root and blocked on FIFOs (E) |
| `validate_result()`, `AgentFailure`, JSON error object | Plugin exceptions and malformed results produced raw tracebacks (§3 pipeline) |
| `sanitize.py` | File contents and names could inject terminal escape sequences |
| `BUILTIN_AGENTS` tuple; `register()` only validates | Removes global mutable registration state, so plugins can't register over built-ins |

### Stage 0.3

| Change | Reason |
|---|---|
| Plugins run in a worker process (`isolation.py`, `worker.py`) | In 0.2.2.1 a trusted plugin could rewrite the CLI's validator, corrupt `--json` output, exit the CLI with status 0, hang it, or read its history ([STAGE_0_3_ASSESSMENT.md](STAGE_0_3_ASSESSMENT.md)) |
| Landlock + rlimits in the worker (`sandbox.py`) | Process separation alone doesn't restrict files or network |
| Trust file with pinned identity (`plugin_config.py`, `integrity.py`) | The environment variable trusted a *name*, so any package providing that name was loaded |
| Static manifest with declared capabilities | Permissions must be declared before any code runs, and approved explicitly |
| `xx plugins inspect/trust/disable/revoke/reset` | Trust decisions need a reviewable, auditable workflow |
| Execution-time recheck, failure counting, quarantine | Trust can change between registration and execution; repeated failures must stop |
| `Context.temp_dir`, `Context.output_dir`; `Context.root` optional | Capabilities are passed explicitly |
| `AgentFailure.diagnostics`, new failure kinds | Worker failures need classification and debuggable output that stays out of stdout |

### Stage 0.3.1

| Change | Reason (audit finding) |
|---|---|
| Runtime read allowlist derived by the worker; prefixes and `/usr/lib`, `/lib`, `/usr/local/lib` no longer granted | 1: with a distribution Python, all of `/usr` was readable |
| seccomp-BPF filter (`socket`, `socketpair`, io_uring, x32/i386, fork/vfork/clone) | 2: UDP and UNIX sockets (including a DGRAM socketpair) weren't restricted by Landlock |
| Drop and verify all capabilities; process creation denied by seccomp; `RLIMIT_NPROC` only as a fallback | 3: UID 0 workers kept every capability, could fork, and could raise hard limits where `CAP_SYS_RESOURCE` exists. `RLIMIT_NPROC=0` also blocked threads for non-root users |
| Pre-parse value budget; no `bytes()` copy; buffer freed before parsing | 4: up to 491 MB and 12.5 s in the parent for a hostile 64 MiB reply |
| `required` enforcement also needs seccomp and the capability drop | Fail closed where the new layers can't be set up |

### Stage 0.3.2

| Change | Reason (self-review finding) |
|---|---|
| seccomp denies `listen`, `accept`, `accept4` | V1: `listen()` without `bind()` auto-bound a port Landlock didn't see; inbound connections reached the plugin |
| seccomp target check on `kill`, `tgkill`, `rt_sigqueueinfo`, `rt_tgsigqueueinfo` (own PID only); `tkill`, pidfd calls, `F_SETOWN`/`F_SETOWN_EX`/`F_SETSIG`, `FIOSETOWN`/`SIOCSPGRP`/`TIOCSPGRP` denied; `required` needs `signals` | V2: on Landlock ABI 4–5 nothing restricted signals to other processes |
| seccomp denies `unshare`, `setns`, `clone` with `CLONE_NEW*` | V3: user and network namespaces could be created |
| Text budget before decoding (`isolation.text_width`) | V4: 537 MB parent peak for an accepted 64 MiB reply |
| Sampled total write limit (`isolation._WriteMeter`); cleanup removes trees the plugin made unreadable | V5: only a per-file limit |
| Listing-only import-path directories (`integrity.import_read_paths`, `sandbox.list`) | V6: `.env` next to code on `PYTHONPATH` was readable |

### Stage 0.3.2 closure

| Change | Reason (audit of 85efcf7) |
|---|---|
| seccomp: `prlimit64`, `sched_set*`, `setpriority`, `ioprio_set` only on PID 0 or self; `ptrace`, `process_vm_*`, `kcmp`, `migrate_pages`, `move_pages`, `perf_event_open`, `process_madvise`, `process_mrelease` denied | F1: a lowered `RLIMIT_CPU` let a plugin get another process killed; F3: scheduling of other same-user processes |
| seccomp: System V IPC, POSIX message queues, keyrings denied | Shared with other processes and not mediated by Landlock |
| Write meter samples until the worker process exits, not until its pipes close | F2: 19.9 GiB written after closing the pipes |
| Write meter counts shared mappings of deleted files (`/proc/<pid>/maps`) | F5: writes through `mmap` after `close` and `unlink` |
| Iterative, descriptor-relative `_remove_tree`; measuring errors are `crash` failures | F4: deep trees leaked temp storage and were reported as plugin exceptions |

The CLI commands (`agents`, `run`, `pipe`), sequential piping, text and JSON
modes, stdin support and project layout are unchanged. `plugins` gained
subcommands in 0.3; `xx plugins` alone still lists plugins.
