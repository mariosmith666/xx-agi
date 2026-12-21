# Writing, Installing and Approving Plugins (Stage 0.3.2)

This guide is for plugin authors and for people who install plugins. The
threat model, and what is and isn't enforced, are in
[SECURITY_MODEL.md](SECURITY_MODEL.md). The worker protocol is described in
[ARCHITECTURE.md](ARCHITECTURE.md).

Short version: a plugin is a Python package. It declares the capabilities it
needs in a static manifest. Nothing runs until you approve it with
`xx plugins trust`, which pins its files by hash and grants capabilities
explicitly. Each call runs in a separate worker process. On Linux x86_64
with Landlock (kernel 6.7 or newer) and seccomp, the kernel enforces the
filesystem, TCP-port, socket-type and process restrictions, and the worker
holds no capabilities, even when you run as root. Anywhere else, the plugin
is refused unless you explicitly accept running it with whatever
protection is available there (`--best-effort`).

## 1. Writing a plugin

### 1.1 The agent class

```python
# mypkg/summarizer.py
from xxagi.agent import Agent, AgentError, Context, Result
from xxagi.options import IntOption

class Summarizer(Agent):
    name = "summarizer"                  # must equal the entry-point name
    description = "First N characters."
    options = {"chars": IntOption(200, 1, 10_000, "characters to keep")}

    def run(self, task: str, ctx: Context) -> Result:
        if not task.strip():
            raise AgentError("summarizer needs input")   # exit 2
        return Result(output=task[: self.option(ctx, "chars")])
```

Rules checked inside the worker before the plugin is registered:

- The entry point must name an `Agent` subclass with a `name` matching
  `^[a-z][a-z0-9_-]{0,31}$` that equals the entry-point name, a `str`
  `description`, and an implemented `run()`.
- `options` values must be exactly `IntOption` or `ChoiceOption`. Custom
  `Option` subclasses can't be described across the process boundary and
  are rejected.
- The `Result` must satisfy the strict JSON contract ([ARCHITECTURE.md](ARCHITECTURE.md)).
  It's checked twice: in the worker, and again in the parent process on
  the decoded reply. The parent's check is the one that counts.

### 1.2 What the plugin sees (`Context`)

| Field | Value in a plugin worker |
|---|---|
| `ctx.options` | Validated values of **this plugin's own declared options** only |
| `ctx.root` | Resolved `--root` (default: current directory) **only with `read_root`**; otherwise `None` |
| `ctx.temp_dir` | A fresh private directory **only with `temp_storage`**; deleted after the call |
| `ctx.output_dir` | The approved output directory **only with `write_output`**; otherwise `None` |
| `ctx.history` | Always empty: earlier pipeline steps aren't sent to the plugin |

The worker's environment contains only `PATH`, `LC_ALL`, `HOME` and
`TMPDIR`. Its working directory is a private, empty, unwritable directory.
Anything the plugin prints to stdout or stderr is captured as diagnostics,
up to 64 KiB, and shown only with `xx --debug`. It never reaches the
command's output.

### 1.3 The manifest

Next to the code, ship a static JSON manifest. XX-AGI reads it without
importing anything.

- **Package plugin** (`mypkg/summarizer.py` inside package `mypkg`): put
  `xxagi_plugin.json` in the top-level package directory, `mypkg/xxagi_plugin.json`.
- **Single-module plugin** (`summarizer.py` at top level): put
  `summarizer.xxagi_plugin.json` next to it.

```json
{
  "manifest_version": 1,
  "plugin_api": 1,
  "plugins": {
    "summarizer": {"capabilities": []}
  }
}
```

- `plugins` maps each entry-point name served by this package to its
  declared capabilities. At most 64 entries are allowed.
- Unknown keys, duplicate keys, an unknown capability, an unsupported
  `plugin_api` or `manifest_version`, or a missing entry for the plugin's
  name all make the plugin `rejected`.
- The manifest is part of the plugin's fingerprint, so editing it
  invalidates an existing approval.
- The manifest must be installed with the code. With setuptools, list it
  as package data:

  ```toml
  [tool.setuptools.package-data]
  mypkg = ["xxagi_plugin.json"]
  ```

### 1.4 Capabilities

Declare the minimum. Every capability is denied unless it is declared **and**
granted.

| Capability | What it allows | Enforced by (with Landlock) |
|---|---|---|
| `read_root` | Read files under the resolved `--root`, passed as `ctx.root` | Landlock read rule on that directory |
| `temp_storage` | Read and write a private temporary directory, `ctx.temp_dir`, deleted after each call | Landlock read/write rule on that directory; 64 MiB per file; total limit below |
| `write_output` | Create and write files under one directory chosen by the approver, `ctx.output_dir` | Landlock read/write rule on that directory; 64 MiB per file; total limit below |
| `network` | Outgoing **TCP** connections (IPv4/IPv6) to approved ports only | Landlock TCP connect rules (ABI 4 or newer) for ports; seccomp allows only TCP sockets and denies `listen`/`accept`. UDP, UNIX, raw and other sockets stay denied |

**Writes, in total (since 0.3.2).** Across `ctx.temp_dir` and the growth
of `ctx.output_dir` during one call, a plugin may add at most 256 MiB of
disk blocks and 10,000 files or directories. Files it keeps open after
deleting them, memfd files, and shared mappings of deleted files count
too. The CLI checks by sampling every 20 ms until the worker has exited
(also after it has closed its output) and once after the call, and kills the worker (`agent_crash`,
"write limit exceeded") when a sample is over the limit. This is not a
filesystem quota: a fast writer can get past the limit before it is
noticed (up to 343 MiB was measured), and what it wrote to `output_dir`
stays. An output directory that already holds more than 20,000 entries is
refused.

With no capabilities, a plugin can compute on its input and return a
result. It can read only what its interpreter needs to run: the standard
library, `lib-dynload`, the shared-library directories its process has
mapped (for example `/usr/lib/x86_64-linux-gnu`), its own files,
`site-packages` and `dist-packages` directories on the import path, plus
time zone data, locale data, `/dev/urandom` and the loader cache if
present. In any other directory on the import path (for example one added
with `PYTHONPATH`), it can list names and import packages and modules, but
it can't read other files there, such as `.env` or configuration files
(since 0.3.2). It can't read the interpreter binary, the rest of
the installation prefix (`bin/`, `include/`, `share/`), `/usr/bin` or
`/etc`. It can't create any socket except connected AF_UNIX stream pairs
(`socket.socketpair()`).

There is no capability for running programs, creating processes,
binding or listening on ports, accepting connections, UDP, UNIX sockets,
namespaces or signalling other processes:
- Execution of files is denied everywhere, including `/usr/bin`.
- `fork`, `subprocess` and `multiprocessing` with processes are denied.
  Threads work.
- TCP `bind`, `listen` and `accept` are always denied, so a plugin can't
  run a server, not even on a port the kernel picks (since 0.3.2).
- `unshare`, `setns` and namespace flags to `clone` are denied (since 0.3.2).
- Signals can be sent only to the worker itself (`os.kill(os.getpid(), …)`,
  `signal.raise_signal`, `signal.pthread_kill`). `os.kill` of any other
  PID, of a process group (`0`, negative PIDs), pidfd signalling and
  `F_SETOWN`/`FIOSETOWN` (SIGIO to another process) raise `PermissionError`
  (since 0.3.2; before, only on Landlock ABI ≥ 6).
- Resource limits, scheduling policy, CPU affinity, nice value and I/O
  priority can be changed only for the worker itself (PID 0 or
  `os.getpid()`): `resource.prlimit`, `os.setpriority`,
  `os.sched_setaffinity` and similar on any other PID, process group or
  user raise `PermissionError` (since the 0.3.2 closure). `ptrace`,
  `perf_event_open` and cross-process memory calls are denied.
- System V IPC (`shmget`, `semget`, `msgget`), POSIX message queues and
  kernel keyrings are denied (since the 0.3.2 closure).
  Libraries built on them, such as `sysv_ipc`, therefore don't work.
- With `network`, **hostnames can't be resolved**: DNS uses UDP, and
  `/etc/resolv.conf` isn't readable. Connect to IP addresses.

### 1.5 Entry point

```toml
# pyproject.toml
[project.entry-points."xxagi.agents"]
summarizer = "mypkg.summarizer:Summarizer"
```

The value must be exactly `module.path:Attr`. Extras (`[extra]`) and other
forms are rejected. The module must be importable from a regular directory
on the import path. The current directory, your home directory, `/` and
their ancestors are removed from the plugin import path. Zip imports aren't
supported, because the module has to be a file that can be fingerprinted.

## 2. Installing and approving

```bash
pip install ./mypkg                       # installs; XX-AGI runs nothing yet
xx plugins                                # summarizer  untrusted  ...
xx plugins inspect summarizer             # identity, fingerprint, declared capabilities
xx plugins trust summarizer               # approve with no capabilities
xx run summarizer "some text"
```

`xx plugins inspect` reads files only and never imports the plugin. Real output:

```
plugin:        upper
status:        trusted: verified; loads on first use
entry point:   upper_plugin:Upper
distribution:  upper-plugin==0.1
location:      .../site/upper_plugin.py
manifest:      .../site/upper_plugin.xxagi_plugin.json (plugin_api 1)
fingerprint:   sha256:6db74302...a7048 (2 file(s))
declared capabilities:
  read_root     read files and directories under --root (passed as ctx.root)
                enforcement: Landlock read rule on the resolved root (kernel-enforced)
trust record:  trusted since 2026-12-19T18:07:00Z; grants read_root; timeout 30s; memory 512 MB; enforcement required
isolation:     worker process + resource limits; Landlock ABI 7; seccomp available (kernel-enforced filesystem, TCP-port, socket-type and process rules; capabilities dropped)
note:          inspection reads files only; no plugin code was run
```

### 2.1 `xx plugins trust`

```bash
xx plugins trust NAME [--grant CAP]... [--timeout SECONDS] [--memory-mb MB]
                      [--output-dir DIR] [--port PORT]... [--best-effort]
```

- **Grants must equal the declaration exactly.** A capability the manifest
  declares but you don't `--grant` is refused, and so is one you grant but
  the manifest doesn't declare. Nothing is broadened silently. If the
  plugin later declares more, its fingerprint changes and it must be
  approved again.
- `--output-dir` is required with `write_output`. `--port` (1–65535, at
  most 32) is required with `network`.
- `--timeout`: wall-clock and CPU limit per call, 1–600 s (default 30).
  `--memory-mb`: address-space limit, 128–8192 (default 512).
- `--best-effort`: allow the plugin to run where Landlock (ABI ≥ 4) or the
  seccomp filter (Linux x86_64 only) is unavailable. The plugin then runs
  in a separate process with resource limits and **only the restrictions
  that could be established**. Without Landlock, that means no filesystem
  or TCP restriction. Without seccomp (for example on aarch64), UDP and UNIX
  sockets are open, and capabilities aren't dropped. The default is
  `required`.
- Approval pins the entry point (`module:attr`), the distribution
  (`name==version`) and the SHA-256 fingerprint of the plugin's files.

### 2.2 Other commands

| Command | Effect |
|---|---|
| `xx plugins` / `xx plugins list` | Every discovered plugin and its status |
| `xx plugins inspect NAME` | Static information; runs no plugin code |
| `xx plugins disable NAME` | Records `disabled`: the plugin is never loaded |
| `xx plugins revoke NAME` | Deletes the trust record: back to `untrusted` |
| `xx plugins reset NAME` / `--all` | Clears failure counts and quarantine |

Statuses:

| Status | Meaning |
|---|---|
| `untrusted` | Installed, no approval. Never imported |
| `trusted` | Approval matches the installed files. Loaded on first use |
| `rejected` | Something doesn't match or isn't valid: integrity, manifest, entry point or distribution changed, fingerprint differs, capability mismatch, name clash with a built-in or another plugin. Never imported |
| `disabled` | You disabled it |
| `quarantined` | 3 consecutive failures. Blocked until `xx plugins reset` |
| `failed` | Approved and verified, but registration failed in the worker this invocation |
| `missing` | An approval exists but no installed entry point has that name |

### 2.3 Updating a plugin

Upgrading the package changes its fingerprint (and usually its version), so
it becomes `rejected` with `fingerprint differs from the approved one`.
Inspect it again, then re-run `xx plugins trust NAME ...`. The old approval
is replaced.

## 3. Configuration

### 3.1 Location

The configuration directory is the first of these that is set:

1. `$XXAGI_CONFIG_DIR`
2. `$XDG_CONFIG_HOME/xxagi`
3. `~/.config/xxagi`

| File | Contents |
|---|---|
| `plugins.json` | Trust records: the only source of plugin trust |
| `plugin_state.json` | Consecutive failure counts and quarantine flags |
| `audit.log` | One JSON object per line for each trust, disable, revoke, reset or quarantine. Rotated to `audit.log.1` at 1 MiB |

Files are written atomically, with mode `0600`, in a directory with mode
`0700`. On read, each file must be a regular file (not a symlink) owned by
you, not writable by group or others, and at most 1 MiB. The directory must
also be owned by you and not group- or other-writable.

### 3.2 Failure behaviour of the configuration

- **Trust file missing:** no plugin is trusted. This is normal.
- **Trust file invalid** (bad JSON, duplicate keys, unknown fields, wrong
  owner or permissions, too large): it's ignored as a whole. No plugin is
  trusted, and every command prints a warning. Built-in agents work normally.
- **State file invalid:** every plugin is blocked, because failure history
  can't be trusted, until `xx plugins reset --all`.
- **Audit log unwritable:** the trust change is still saved, and a warning
  says it wasn't audited.

`plugins.json` is meant to be written by `xx plugins`. Its format, which is
validated strictly:

```json
{
  "format": "xxagi-trust",
  "version": 1,
  "plugins": {
    "upper": {
      "decision": "trusted",
      "approved_at": "2026-12-19T01:03:49Z",
      "entry_point": "upper_plugin:Upper",
      "distribution": "upper-plugin==0.1",
      "fingerprint": "sha256:6db743025caed3814fa275bedc900d0c6d7b8be4fb3a2256ecd8d8c4920a7048",
      "grants": ["read_root"],
      "limits": {"memory_mb": 512, "timeout_seconds": 30},
      "network_ports": [],
      "output_dir": null,
      "enforcement": "required"
    }
  }
}
```

## 4. Failure behaviour

| What happens in the plugin | Result | JSON `error.type` | Counted toward quarantine |
|---|---|---|---|
| Import fails, interface invalid, constructor raises | exit 3 | `agent_init` | yes |
| `run()` raises `AgentError` or `ConfigError` | exit 2 | `usage` | no |
| `run()` raises anything else | exit 3 | `agent_exception` | yes |
| Result breaks the contract, in the worker or in the parent's re-check | exit 3 | `agent_contract` | yes |
| Exceeds `--timeout` (wall or CPU) | worker killed, exit 3 | `agent_timeout` | yes |
| Worker dies (signal, `os._exit`, memory/file-size limit) | exit 3 | `agent_crash` | yes |
| Malformed, oversized (>64 MiB, or >128 MiB as text: see SECURITY_MODEL.md §5) or missing reply | exit 3 | `agent_protocol` | yes |
| Writes more than the total limit (§1.4); or makes its temp directory unreadable or itself non-dumpable so the CLI can't measure, when the CLI isn't root | worker killed, exit 3 | `agent_crash` | yes |
| `write_output` directory holds more than 20,000 entries | exit 3 | `agent_unavailable` | no |
| Sandbox required but unavailable on this machine (the message names what is missing: Landlock rules, seccomp, capability drop), or a required path is missing | exit 3 | `agent_sandbox` | no (not the plugin's fault) |
| Run as root, and a path the worker needs (interpreter, import path, plugin, `--root`, output directory) is reachable only through root's permission override: `required path '…' unavailable: Permission denied` | exit 3 | `agent_sandbox` | no |
| The plugin tries something denied (opening a file, creating a socket or a process) | the call raises `PermissionError` in the plugin; uncaught → exit 3 | `agent_exception` | yes |
| Worker couldn't be started | exit 3 | `agent_unavailable` | no |
| Trust, files or state changed since the command started | exit 3 | `agent_blocked` | no |

- A success resets the count. After **3 consecutive** counted failures,
  the plugin is quarantined, and the quarantine is audited. A changed
  fingerprint starts with a clean count.
- Built-in agents are never affected. A plugin that failed to register
  produces a warning in `xx agents`, and `xx run analyst` isn't affected
  at all.
- Error messages are clipped, and terminal-escaped before printing. The
  worker's diagnostics (tracebacks, prints) are shown only with `--debug`.
- Nothing is retried automatically.

## 5. Migrating from Stage 0.2.x

| 0.2.x | 0.3 |
|---|---|
| `XXAGI_TRUSTED_PLUGINS=name` imports `name` | The variable grants **nothing**, and setting it prints a warning. Use `xx plugins trust name` |
| No manifest needed | `xxagi_plugin.json` or `<module>.xxagi_plugin.json` required |
| Plugin ran in the CLI process | Plugin runs in a worker process. Its prints go to diagnostics |
| `ctx.history` held earlier steps | Always empty for plugins |
| `ctx.root` always set | Only with `read_root`. Otherwise `None` |
| `ctx.options` held every `-o` string in the pipeline | Only the plugin's own declared options |
| Custom `Option` subclasses allowed | Only `IntOption` and `ChoiceOption` |
| A trusted plugin that failed to import was an unknown agent (exit 2) | `agent_init` failure (exit 3) |
| `load_registry(trusted=...)` | Argument accepted and ignored |

Built-in agents, the `agents`/`run`/`pipe` commands, the `-o` rules, text and
JSON output shapes and exit codes for built-ins are unchanged.

## 6. Changes in Stage 0.3.1

These can break plugins that worked under 0.3:

| 0.3 | 0.3.1 | What to do |
|---|---|---|
| The whole interpreter prefix was readable (all of `/usr` for a distribution Python) | Only the derived runtime allowlist (§1.4) | Read data through `--root` (`read_root`) or ship it inside the plugin package |
| UDP and UNIX sockets worked, even without `network` | Denied for every plugin | Use TCP to an approved port, by IP address |
| `RLIMIT_NPROC=0` (threads failed for non-root users) | Process creation denied by seccomp; threads work | Nothing: threads are usable again |
| A root-run worker could read any file root could | The worker has no capabilities, so as root it reaches only what UID 0 reaches through ordinary permissions (owner, group, other bits) | Keep the interpreter, plugins, `--root` and output directory root-owned or world-readable, or run as a normal user |
| `required` needed Landlock ABI ≥ 4 | Also needs the seccomp filter and the capability drop (Linux x86_64) | On other architectures, approve with `--best-effort` only after reading §2.1 |

Existing approvals stay valid. The fingerprint, the trust file format and
the manifest are unchanged.

## 7. Changes in Stage 0.3.2

These can break plugins that worked under 0.3.1:

| 0.3.1 | 0.3.2 | What to do |
|---|---|---|
| Every file in every import-path directory was readable | Outside `site-packages`/`dist-packages`, only packages (with `__init__`) and module files; namespace packages and symlinked modules there can't be imported; other files can't be read | Install dependencies (into a virtual environment's `site-packages`), or make them regular packages; read data through `--root` or ship it inside the plugin package |
| `listen()` and `accept()` worked with `network` (and `listen()` without `bind()` opened a port) | Denied | Plugins can be clients only |
| Signals to other processes were allowed on Landlock ABI 4–5 | Denied on every ABI; signals to the worker itself still work | Nothing, unless the plugin signalled other processes |
| `unshare` and `setns` were allowed (user namespaces) | Denied | Nothing for ordinary plugins |
| Only 64 MiB per file | Also 256 MiB and 10,000 new entries in total per call | Write less, or stream results through the reply |
| Replies up to 64 MiB of any text | Also ≤ 128 MiB as text: a reply containing an astral character (emoji) can be at most 32 MiB, one containing other non-Latin-1 text at most 64 MiB | Keep large results in `output_dir` |
| Any `write_output` directory | At most 20,000 existing entries | Approve a smaller or dedicated output directory |
| `required` needed signal scoping only for one test | `required` also needs signal restriction (seccomp or Landlock ABI ≥ 6), present wherever the seccomp filter is | Nothing on Linux x86_64 |
