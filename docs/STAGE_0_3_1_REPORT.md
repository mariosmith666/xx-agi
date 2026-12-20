# Stage 0.3.1: Independent Security Audit Remediation

Branch `claude/stage-0.3.1-audit-remediation`, based on Stage 0.3 (`a5f491d`,
branch `claude/stage-0.3-plugin-isolation`, unchanged). PR #2 (Stage 0.3)
is still open and has not been merged. No pull request has been opened for 0.3.1.
Evidence is in `TEST_RESULTS.md` (logs) and `STAGE_0_3_1_ASSESSMENT.md`
(the findings reproduced against 0.3, written before any change).

## 1. Summary

| # | Finding | 0.3 (measured) | 0.3.1 (measured) | Status |
|---|---|---|---|---|
| 1 | Runtime reads granted whole interpreter prefixes (`/usr` for a distribution Python) plus `/usr/lib`, `/lib`, `/lib64`, `/usr/local/lib` | interpreter binary, `/usr/include`, `/usr/bin`, `/usr/share/doc` readable | all denied; the stdlib, extension modules, OpenSSL, sqlite and time zones still work | **fixed** |
| 2 | UDP and UNIX sockets unrestricted (Landlock ABI 7 has no rule for them) | UDP, UNIX pathname and datagram-socketpair messages **arrived** at the parent's listener | denied (`EACCES`) for every plugin; the listener received nothing; approved TCP still works | **fixed on Linux x86_64**; elsewhere `required` is refused |
| 3 | Root: rlimits could be raised with `CAP_SYS_RESOURCE`; `RLIMIT_NPROC` ignored for UID 0 | `fork` succeeded as root; worker kept 40 capabilities | all capability sets 0, checked with `capget`; `fork` denied for every UID by seccomp; raising a hard limit refused | **fixed**; UID stays 0 (documented) |
| 4 | Parent parsed up to 64 MiB of reply into Python objects | 64 MiB of small ints: accepted, 491 MB peak, 12.5 s | rejected before parsing: 201 MB peak, 0.6 s | **fixed**: peak under 4× the reply size for every hostile case |
| + | Not in the audit: a `socketpair(AF_UNIX, SOCK_DGRAM)` can `sendto()` any pathname socket | message arrived | denied | **fixed** |
| + | Not in the audit: threads fail for non-root plugins (`RLIMIT_NPROC=0`) | `can't start new thread` | threads work | **fixed** |
| + | Not in the audit: `os.urandom` fails in uv-built interpreters (`/dev/urandom` not readable) | `NotImplementedError` | works | **fixed** |

All of the following ran here and passed:
- 331 tests on 6 interpreters (CPython 3.9–3.13);
- 3 repeated runs each;
- `-X dev -W error`;
- 4 interpreters as `nobody`;
- every module on its own.

Six deliberate mutations of the defences were each caught by the tests.
See `TEST_RESULTS.md`.

## 2. Finding 1: filesystem reads

**Cause.** `isolation.python_read_paths()` granted `sys.prefix`,
`exec_prefix` and both `base_` prefixes. `SYSTEM_READ_PATHS` added library
trees. Both were derived from installation layout, not from what the
interpreter loads.

**Change.** The worker builds its own allowlist before Landlock is
applied, in `sandbox.runtime_read_paths`. It has two parts.

Required paths. A failure to determine any of them is a `sandbox` error,
never a silent skip:
- the entries of the isolated (`-I -S`) interpreter's `sys.path` that
  exist, minus the plugin import path: the standard library and
  `lib-dynload`. The standard library is located via `json.__file__`, and
  if it isn't on the path, that is an error;
- the directory of every shared object mapped into the process, read from
  `/proc/self/maps`: libc, the loader, libpython, loaded extension modules.
  Finding none is an error;
- the `xxagi` package directory.

Optional paths: `/dev/urandom`, `/etc/ld.so.cache`, `/etc/localtime`,
`/usr/share/zoneinfo` and the C.UTF-8 locale. Each one that is absent is
reported by name in `enforcement.optional_absent`. Its absence doesn't
stop the plugin.

The parent no longer sends prefixes. It sends the plugin import path, the
plugin's root and the granted directories. `python_read_paths` and
`SYSTEM_READ_PATHS` were removed. A required path that disappears before
Landlock is applied causes "required path … unavailable".

**Tests.** `RuntimeReadAllowlistTest`:
- the interpreter binary, `include/`, `/usr/bin`, `/usr/share/doc` and
  `/etc/passwd` are denied;
- a battery of stdlib and extension modules works;
- the derived list contains no prefix or system tree.

`RequiredPathTest`: missing required path → error; missing optional path
→ reported, harmless; no stdlib → error. Mutation M1 (prefixes restored)
fails 3 tests.

**Remaining.** Readable, because imports need them:
- the plugin import path (`site-packages`, including other installed
  packages);
- the directories of mapped shared libraries, which on Debian is all of
  `/usr/lib/x86_64-linux-gnu`.

Narrowing these to single files would break extension modules that load
further libraries at run time.

## 3. Finding 2: UDP and UNIX sockets

**Mechanisms evaluated** (see the assessment):
- **Landlock ABI 7:** has no rule for UDP or for pathname UNIX sockets.
- **Network namespace:** rejected. Pathname sockets are filesystem
  objects, so a namespace doesn't stop them. An empty namespace also has no
  route out, so approved TCP would stop working. And it needs unprivileged
  user namespaces, which many systems disable.
- **seccomp-BPF:** selected.

**Change.** `sandbox.apply_seccomp` installs a filter after Landlock, with
`TSYNC`, so it covers every thread. It is hand-assembled, so there is no
new dependency. The filter:

| System call | Rule |
|---|---|
| any, when `arch` ≠ x86_64 (e.g. `int 0x80` i386 entry) | `EACCES` |
| x32 numbers (≥ `0x40000000`) | `EACCES` |
| `socket` | allowed only with the `network` capability, and only `AF_INET`/`AF_INET6` + `SOCK_STREAM` + protocol 0 or TCP. Everything else (UDP, raw, UNIX, netlink, packet, SCTP, MPTCP) → `EACCES` |
| `socketpair` | only `AF_UNIX` + `SOCK_STREAM`, which `asyncio` and `multiprocessing` use; datagram pairs → `EACCES` |
| `io_uring_setup` / `enter` / `register` | `EACCES`: io_uring can open sockets without `socket()` |
| `fork`, `vfork`, `clone` without `CLONE_THREAD` | `EACCES` (Finding 3) |
| `clone3` | `ENOSYS`, so the C library falls back to `clone`, which the filter can inspect |

Landlock still decides which TCP ports a `network` plugin may connect to.
seccomp decides that TCP is the only transport. Unsupported means
non-x86_64, or a kernel without seccomp. There, `required` plugins are
refused before the plugin is imported: "required isolation unavailable …
missing seccomp". `--best-effort` runs without the filter and reports
`seccomp: false`.

**Tests.** `TransportTest` uses real UDP and UNIX listeners in the parent:
- UDP denied without `network` and with it;
- UNIX pathname, abstract and datagram-socketpair denied;
- TCP denied without `network`, and works on the approved port with it;
- io_uring, x32 and `int 0x80` denied;
- every listener asserts that nothing arrived.

`UnsupportedEnvironmentTest` simulates no seccomp and another
architecture.

Mutations:
- M2 (filter claims success but isn't installed): 8 failures;
- M5 (UDP allowed with `network`): 1;
- M6 (any socketpair type): 1 test (2 subtests).

**Remaining.**
- DNS doesn't work, even with `network`. It needs UDP and
  `/etc/resolv.conf`. Connect by IP address.
- Covert channels through granted directories, timing, and kernel bugs
  are out of scope.
- Non-x86_64 architectures (aarch64 included) are untested. On those,
  `required` is refused by design, not enforced.

## 4. Finding 3: root and resource limits

**Evaluated** (see the assessment):

| Option | Decision | Reason |
|---|---|---|
| Refuse plugins when run as root | not adopted | breaks root-only containers (like this one) and adds nothing once capabilities are dropped |
| Switch to another UID | not adopted | needs a target account, and loses access to root-owned plugin, root and output directories. Landlock already confines files regardless of UID |
| Drop every capability, verify with `capget` | **adopted** | without `CAP_SYS_RESOURCE`, UID 0 can't raise a hard limit |
| Deny process creation with seccomp | **adopted** | works for UID 0, where `RLIMIT_NPROC` doesn't |

**Change.** `sandbox.drop_capabilities` runs after the rlimits and before
`no_new_privs` and Landlock. It:
1. drops each capability from the bounding set (`PR_CAPBSET_DROP`);
2. clears the ambient set;
3. sets effective, permitted and inheritable to 0 (`capset`);
4. reads them back (`capget`) and checks the bounding set.

Any failure, or anything left, is a `sandbox` error **in both modes**.
That error is not reported as "unavailable", because a partial drop would
leave a privileged worker. `RLIMIT_NPROC=0` is now set only where seccomp
is unavailable. Where seccomp is available, it covers process creation for
every UID and leaves threads working.

**Tests.** `PrivilegeTest`:
- all capability sets are 0 inside a real worker;
- `setrlimit` raising a hard limit is refused;
- the open-file limit is enforced;
- `fork` is denied (as root and as `nobody`, depending on who runs the
  suite; both were run).

`UnsupportedEnvironmentTest.test_failed_capability_drop_refuses_in_any_mode`
covers the failed-drop case. Mutation M3 (drop claims success but doesn't
drop) fails `test_no_capabilities_in_the_worker` when run as root.

**What couldn't be shown here.** Root in this container already lacks
`CAP_SYS_RESOURCE`, so the original bypass (root raising its hard limit)
couldn't be reproduced. The fix is checked through its precondition: the
capability sets are verified to be empty, and the test catches a fake
drop.

**Remaining.**
- The worker keeps UID 0 when the CLI runs as root. Files it creates are
  root-owned, inside granted directories only.
- Without `CAP_DAC_OVERRIDE` and `CAP_DAC_READ_SEARCH`, a root-run worker
  reaches only what UID 0 reaches through ordinary permissions. A plugin,
  import path or `--root` inside another user's private directory makes it
  refuse to start (fail-closed). The CI workflow found this; see
  TEST_RESULTS §12.
- Running as a normal user remains the recommendation.

## 5. Finding 4: parent memory while parsing a reply

**Change.** Strict JSON is unchanged: duplicate keys, `NaN` and integer
size are still rejected, and the response contract is still validated
exactly. Before decoding, `isolation.structure_count` counts structural
characters (`,` `[` `{`) outside string literals. The budget is
`2 × strictjson.MAX_NODES + 65,536` (2,065,536). No valid reply can
exceed it, because the worker caps `data` and `warnings` at 1,000,000
values each.

The count itself is linear and bounded:
- It first counts every structural character. If that fits the budget,
  no further work is needed.
- Otherwise it removes escaped backslashes and quotes, then the string
  contents, and counts again.
- If there are more strings than twice the budget, the reply is rejected
  at once, without the string-removal pass. That pass alone cost 456 MB
  on 64 MiB of empty strings.

`_decode_and_parse` decodes the buffer and clears it before parsing. The
extra `bytes(out)` copy is gone.

A full streaming parser was rejected. In pure Python it would be much
slower on legitimate large replies, and a C parser would be a new
dependency.

**Evidence** (`TEST_RESULTS.md` §7):
- Every hostile 64 MiB reply is now rejected, with a peak of 134–251 MB
  and at most 2.1 s. In 0.3, four of them were accepted, with peaks up to
  491 MB and times up to 12.5 s.
- Valid replies behave as before: 1M integers, 0.81 s against 0.78 s.

**Tests.** `ReplyBoundTest` (9):
- the budget, string contents not counted, escape runs, nesting;
- the buffer is released;
- strict JSON rules unchanged;
- the peak for a 64 MiB hostile reply stays under 4× its size.

`ForgedReplyEndToEndTest`: a real worker writes a forged reply → exit 3.
Mutation M4 (no budget): 2 failures, 3 errors.

**Remaining.** A valid reply near the budget still builds up to about 2M
Python objects. That is bounded and accepted.

## 6. Worker sequence (0.3.1)

The worker starts as `python -I -S -B`. Then:
1. Derive the runtime allowlist.
2. Set rlimits.
3. Drop capabilities.
4. Set `no_new_privs`.
5. Apply Landlock: reads (granted ∪ runtime), writes, TCP ports, signal
   and abstract-socket scoping.
6. Install the seccomp filter.
7. In `required` mode, refuse if Landlock, TCP rules, seccomp or the
   capability drop is missing. The refusal comes before the plugin is
   imported.
8. Import the plugin and run it.

The enforcement report sent to the parent adds:
- `seccomp`, `seccomp_tcp`;
- `capabilities_dropped`, `euid`, `bounding_set_empty`;
- `read_rules`, `optional_absent`;
- `nproc_zero`, `nproc_applies`.

## 7. Compatibility

| Change | Effect | What to do |
|---|---|---|
| Interpreter prefix no longer readable | a plugin that read e.g. `/usr/share/...` now gets `PermissionError` | read through `--root` (`read_root`) or ship the data in the package |
| UDP and UNIX sockets denied for all plugins | no DNS, no syslog socket, no UNIX IPC | TCP to an approved port, by IP address |
| `required` needs seccomp + capability drop | Linux non-x86_64 refuses `required` | `--best-effort` only after reading SECURITY_MODEL §6.3 |
| Threads work for non-root users | fix | none |

The trust file, manifest format and fingerprints are unchanged. Existing
approvals stay valid. There are no new dependencies. Python 3.9–3.13 are
tested. `xx --version` prints `xx 0.3.1`.

**Platforms:**

| Platform | Status |
|---|---|
| Linux x86_64, Landlock ABI 7 | tested |
| aarch64 | not tested (refused in `required` mode) |
| Landlock ABI 4–5, or no Landlock | not tested |
| macOS | not tested (`--best-effort` only) |
| Windows | not supported for plugins |
| PyPy, CPython 3.14 | not tested |

## 8. Files changed (since `a5f491d`)

| File | Change |
|---|---|
| `src/xxagi/sandbox.py` | runtime allowlist, optional paths, capability drop, seccomp filter, NPROC fallback |
| `src/xxagi/worker.py` | new sequence, required-mode check covers seccomp and capabilities |
| `src/xxagi/isolation.py` | `python_read_paths` removed; pre-parse value budget; buffer released before parsing |
| `src/xxagi/registry.py` | sends import path, plugin root and grants only |
| `src/xxagi/plugin_admin.py`, `capabilities.py`, `cli.py` | text describes seccomp and the capability drop |
| `src/xxagi/__init__.py`, `pyproject.toml` | 0.3.1 |
| `scripts/release_check.sh` | runs `test_sandbox_hardening` on its own as well |
| `tests/helpers.py` | `HAS_SANDBOX` also requires seccomp |
| `tests/test_sandbox_hardening.py` | **new**, 32 tests |
| `docs/` | SECURITY_MODEL, ARCHITECTURE, PLUGINS, README, TEST_RESULTS; this report; the assessment |

No existing test was changed or removed.

## 9. Definition of done

| Requirement | Met | Evidence |
|---|---|---|
| Filesystem access narrowed | yes | probe §6, `RuntimeReadAllowlistTest`, M1 |
| Network enforced or explicitly bounded | enforced on Linux x86_64; refused in `required` mode elsewhere; DNS limitation documented | `TransportTest`, probe, M2/M5/M6 |
| Privileged rlimit bypass addressed | yes, via capability drop and seccomp process rule; UID 0 retained and documented | `PrivilegeTest`, probe, M3 |
| Parent reply memory bounded | yes | §7 benchmark, `ReplyBoundTest`, M4 |
| Security tests actually pass | 331/331 on 6 interpreters, 1 skip as root (chmod), 0 as `nobody`; nothing on the security path skipped here | `TEST_RESULTS.md` §2–§5 |

## 10. Independent verification (CI)

The `security-verification` workflow runs on fresh GitHub-hosted
`ubuntu-24.04` x86_64 runners, on two different kernels (Azure and AWS
7.0, Landlock ABI 8). There, all 92 enforcement tests ran and passed with
0 skipped, both as an unprivileged user and as root holding
`CAP_SYS_RESOURCE`. The gate fails on any skip. Details and run IDs are in
TEST_RESULTS §12.

## 11. Install and verify

```bash
sha256sum -c XX-AGI-Stage-0.3.1-Audit-Remediation.zip.sha256
unzip XX-AGI-Stage-0.3.1-Audit-Remediation.zip
cd XX-AGI-Stage-0.3.1-Audit-Remediation
python3 -m venv .venv && .venv/bin/pip install .
.venv/bin/xx --version                       # xx 0.3.1
scripts/release_check.sh python3             # compile, 3 runs, modules, smoke tests
PYTHONPATH=src python3 -c 'from xxagi.sandbox import landlock_abi, seccomp_supported; print("Landlock ABI", landlock_abi(), "seccomp", seccomp_supported())'
```

`required` enforcement needs Landlock ABI ≥ 4 and `seccomp True`. If
either is missing, the enforcement tests are skipped. A skipped test has
not passed.
