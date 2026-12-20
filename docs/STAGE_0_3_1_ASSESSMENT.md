# Stage 0.3.1 Assessment: Independent Security Audit Findings

Written before any Stage 0.3.1 code change, against Stage 0.3 (commit
`a5f491d`, branch `claude/stage-0.3-plugin-isolation`, unchanged). Each
finding was reproduced with a probe plugin, approved with **no
capabilities** and `required` enforcement, on Linux 6.18 x86_64 with
Landlock ABI 7. The probe ran as `root` and as `nobody`. A listener in the
parent recorded what actually arrived.

## Environment facts that affect the findings

- `root` in this container has every capability **except
  `CAP_SYS_RESOURCE`** (`CapEff: 000001fffeffffff`). On an ordinary host,
  root has `CAP_SYS_RESOURCE` as well.
- Seccomp is available (`Seccomp: 0`, no filter is applied to the session).
  `int 0x80` (the i386 entry point) works from 64-bit processes. Unprivileged
  user namespaces are enabled.
- Two CPython 3.13.18 builds exist: `/usr/local/bin/python3.13` (prefix
  `/usr/local`, first on the default `PATH`) and `/usr/bin/python3.13`
  (prefix `/usr`). The Stage 0.3 runs as root used the first, and the runs
  as `nobody` (`PATH=/usr/bin:/bin`) used the second. Both report 3.13.18, so
  the recorded results are correct, but the builds differ. Stage 0.3.1
  records interpreter paths.

## Finding 1: the runtime read allowlist is too broad. Confirmed.

`isolation.python_read_paths()` grants `sys.prefix`, `sys.exec_prefix` and
both `base_` prefixes. For `/usr/bin/python3.13`, that is **all of `/usr`**.
`SYSTEM_READ_PATHS` adds `/usr/lib`, `/lib` (the same as `/usr/lib` with a
merged `/usr`), `/usr/local/lib` and `/lib64`.

| Probe (no capabilities) | root | nobody |
|---|---|---|
| read `/usr/bin/python3.13` | **allowed** | **allowed** |
| list `/usr/include` | **allowed** | **allowed** |
| list `/usr/share/doc`, `/usr/bin` | **allowed** | **allowed** |
| read `/etc/passwd` | denied | denied |

With the uv-built 3.9, the prefix is the interpreter's own directory, so
`/usr/share/doc` and `/usr/bin` were denied, but the interpreter's `bin/`
and `include/` were readable.

What the worker actually needs, measured with `python -I -S` on all five
interpreters:

- `sys.path` of an isolated interpreter: the stdlib directory and
  `lib-dynload`. The `pythonXY.zip` entry doesn't exist on any of them.
- Directories of the shared objects mapped into the process: always
  `/usr/lib/x86_64-linux-gnu` (libc and the loader). For the Debian 3.11
  and 3.12 builds, `lib-dynload` too.
- The xxagi package and the plugin import path, which the parent already
  passes.

**Plan:** the worker derives its runtime allowlist itself, before Landlock:

- **required:** isolated `sys.path` entries, mapped shared-object
  directories, the xxagi package directory. Any failure → `sandbox` error.
- **optional:** time zone, locale and the loader cache. Each absence is
  reported by name.

The parent stops sending prefixes and `/usr/lib`.

## Finding 2: UDP and UNIX sockets are unrestricted. Confirmed, and one more path found.

| Probe (no capabilities) | root | nobody | Arrived at the listener |
|---|---|---|---|
| `socket(AF_INET, SOCK_DGRAM)` + `sendto(127.0.0.1)` | **sent** | **sent** | yes |
| `socket(AF_UNIX)` + `connect(<pathname>)` | **connected** | **connected** | yes |
| `socketpair(AF_UNIX, SOCK_DGRAM)` + `sendto(<pathname>)` | **sent** | **sent** | yes |

The third row was not in the audit. A datagram socketpair can address any
pathname socket, and Landlock has no rule for it (ABI 7).

Options considered:

| Mechanism | UDP | UNIX pathname | Keeps approved TCP | Needs | Verdict |
|---|---|---|---|---|---|
| Landlock (ABI 7) | no | no (abstract only, ABI ≥ 6) | yes | nothing | already used; insufficient |
| Network namespace (unprivileged userns) | yes | **no**: pathname sockets are filesystem objects | **no**: an empty namespace has no route out | userns enabled (often disabled or restricted by AppArmor) | rejected |
| seccomp-BPF on `socket`/`socketpair`/`io_uring_*` | yes | yes | yes, with Landlock still choosing the ports | `PR_SET_NO_NEW_PRIVS` (already set), a per-architecture filter | **selected**, x86_64 only (the only architecture that can be tested here). Other architectures fail closed in `required` mode |

Filter policy:

- `socket()`: allowed only as `AF_INET`/`AF_INET6` + `SOCK_STREAM` + protocol
  0 or TCP, and only with the `network` capability. This rejects UDP, raw,
  SCTP, MPTCP, UNIX, netlink and packet sockets.
- `socketpair()`: allowed only as `AF_UNIX` + `SOCK_STREAM` (still usable
  by `asyncio` and `multiprocessing`).
- `io_uring_setup`/`enter`/`register`: denied, because io_uring can create
  and use sockets without the `socket` system call.
- x32 system calls and any non-x86_64 ABI (`int 0x80`): denied.

## Finding 3: privileged execution and resource limits. Confirmed in part.

- `apply_rlimits` sets soft = hard. Raising a hard limit needs
  `CAP_SYS_RESOURCE`. In this container, root lacks it, so the probe's
  raise was refused (`not allowed to raise maximum limit`). **On a normal
  host, root has it, and the worker keeps all of root's capabilities, so
  the limits could be raised.** This can't be demonstrated here.
- `fork()` as root: **allowed** (`RLIMIT_NPROC` is ignored for UID 0). As
  `nobody`: denied (`EAGAIN`).
- As root, the worker keeps `CAP_SYS_ADMIN`, `CAP_NET_RAW`, `CAP_NET_ADMIN`,
  `CAP_DAC_OVERRIDE`, `CAP_BPF` and 35 more.

Options considered:

| Option | Verdict |
|---|---|
| Refuse plugins when running as root | rejected as the default: it breaks root-only containers (like this one) without improving on dropping every capability |
| Switch to another UID (for example `nobody`) | rejected: needs a target account, and breaks access to root-owned plugin, root and output directories. Landlock already confines files |
| **Drop every capability in the worker** (bounding set, ambient, effective, permitted, inheritable), then verify with `capget` | **selected**: with no `CAP_SYS_RESOURCE`, hard limits can't be raised even by UID 0. Failure to drop or verify → `sandbox` error |
| **Deny process creation with seccomp** (`fork`, `vfork`, `clone` without `CLONE_THREAD`, `clone3` → `ENOSYS` so threads fall back to `clone`) | **selected**: it works for UID 0, where `RLIMIT_NPROC` doesn't |

## Finding 4: parent memory while parsing a reply. Confirmed.

From Stage 0.3: a forged 64 MiB reply of small integers peaked at 356 MB
and took 14.5 s to parse. The cost is building 32 million Python objects
after receipt. The path also copies the buffer (`bytes(out)`) and decodes
it while the raw buffer is still alive.

**Plan:** keep the 64 MiB cap and the strict parser (duplicate keys, `NaN`,
integer size, exact shape). Add a **pre-parse value budget**: count the
structural characters `,` `[` `{` outside string literals. That count is ≥
the number of values minus one. Reject above `2 × strictjson.MAX_NODES` plus
a margin, which is more than any valid reply can contain, since `data` and
`warnings` are each validated to ≤ 1,000,000 values in the worker. Also
release the raw buffer before parsing and drop the extra copy. A full
streaming parser was rejected: pure Python would be 10–50× slower on
legitimate large replies, and a C parser would be a new dependency.

## Out of scope for 0.3.1, still documented

Reading the plugin import path (`site-packages`) is needed for plugin
imports and dependencies. It remains readable, and is documented as before.
