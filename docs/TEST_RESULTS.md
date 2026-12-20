# Test Results (Stage 0.3.1)

Recorded on 2026-12-19. Every log below is copied verbatim from a run.
Nothing was re-typed or edited, except where a line says it was shortened.
The test runs (§2–§5) are of commit `f958c79`, the last change to code,
tests or scripts. Later commits change documentation only. The probe (§6)
and the startup measurement (§9) ran on the same source afterwards.

## 0. Environment

```
commit: f958c79
Linux 6.18.44-fc-v3140 x86_64
Landlock ABI 7 | seccomp filter supported: True
/root/.local/share/uv/python/cpython-3.9-linux-x86_64-gnu/bin/python3.9 = 3.9.25 prefix /root/.local/share/uv/python/cpython-3.9-linux-x86_64-gnu
/root/.local/share/uv/python/cpython-3.10-linux-x86_64-gnu/bin/python3.10 = 3.10.20 prefix /root/.local/share/uv/python/cpython-3.10-linux-x86_64-gnu
/usr/bin/python3.11 = 3.11.18 prefix /usr
/usr/bin/python3.12 = 3.12.3 prefix /usr
/usr/local/bin/python3.13 = 3.13.18 prefix /usr/local
/usr/bin/python3.13 = 3.13.18 prefix /usr
```

- **Landlock ABI used:** 7, the highest this kernel offers. XX-AGI needs
  ABI ≥ 4 for `required` mode: filesystem rules plus TCP port rules. It
  uses signal and abstract-socket scoping when ABI ≥ 6.
- **seccomp:** the filter is built for x86_64 only. It ran on x86_64.
- **Two CPython 3.13.18 builds** exist here, with different prefixes. The
  Stage 0.3 record didn't tell them apart. Since 0.3.1, every log names
  the interpreter path, and both builds are tested.
- **root in this container has every capability except `CAP_SYS_RESOURCE`.**
  So the 0.3 weakness, root raising its own hard limits, can't be
  reproduced here. The 0.3.1 fix doesn't depend on reproducing it. The
  worker drops every capability and checks the result with `capget`.
  `test_no_capabilities_in_the_worker` checks it from inside a real worker,
  and mutation M3 (§8) shows the test catches a drop that only claims
  success.

## 1. Test inventory: 331 tests

| Module | Tests | Change in 0.3.1 |
|---|---|---|
| `tests/test_analyst.py` | 21 | |
| `tests/test_cli.py` | 11 | |
| `tests/test_fs_security.py` | 26 | |
| `tests/test_pipeline.py` | 22 | |
| `tests/test_plugin_security.py` | 60 | |
| `tests/test_plugins.py` | 36 | |
| `tests/test_researcher.py` | 26 | |
| `tests/test_sandbox_hardening.py` | 32 | **new** |
| `tests/test_strict_json.py` | 28 | |
| `tests/test_strict_json_limits.py` | 42 | |
| `tests/test_strict_json_options.py` | 17 | |
| `tests/test_subprocess.py` | 10 | |
| **Total** | **331** | |

No existing test was changed or removed. `tests/helpers.py` changed in one
place: `HAS_SANDBOX` now also requires `seccomp_supported()`.

The new module, `test_sandbox_hardening.py`, has these test classes:

| Class | Tests | What runs for real |
|---|---|---|
| `RuntimeReadAllowlistTest` | 5 | a sandboxed worker tries to read the interpreter binary, `include/`, `/usr/bin`, `/usr/share/doc` and `/etc/passwd` (denied); the stdlib, extension modules and time zones work; the derived allowlist holds no prefix or system tree |
| `RequiredPathTest` | 3 | a required path that is missing → `sandbox` error; a missing optional path is reported by name and does no harm; no stdlib found → error |
| `TransportTest` | 6 | real UDP and UNIX listeners in the parent: UDP is denied with and without `network`; UNIX pathname, abstract and datagram-socketpair are denied; TCP is denied without `network` and works on the approved port with it; io_uring, x32 and `int 0x80` are denied. Each listener asserts that **nothing arrived** |
| `PrivilegeTest` | 4 | all capability sets are 0; hard limits can't be raised; the open-file limit is enforced; `fork` is denied for every UID |
| `UnsupportedEnvironmentTest` | 4 | no seccomp, or another architecture: `required` is refused before the plugin is imported; a failed capability drop refuses in either mode; `best_effort` names what's missing |
| `ReplyBoundTest` | 9 | value budget, strings not counted, escape runs stay linear, nesting, buffer released, strict JSON rules unchanged, peak memory under 4× the reply size for a 64 MiB hostile reply |
| `ForgedReplyEndToEndTest` | 1 | a real worker writes a forged 64 MiB reply to the protocol pipe → exit 3, "more than … JSON values" |

## 2. Skips

- As **root**, 1 test is skipped: the real `chmod 000` test in
  `test_fs_security`, because root ignores file permissions.
- As **nobody** (uid 65534), nothing is skipped.
- 18 of the 32 new tests are marked `needs Landlock ABI >= 4 and seccomp on
  x86_64`. All 18 ran here. On a machine without both, they would be
  skipped, and so would the 12 enforcement tests in `test_plugin_security`.
  The other 14 run anywhere: the reply bounds, plus the unsupported-
  environment tests, which simulate the missing feature.

**Not tested** (no such machine was available):
- aarch64 and other non-x86_64 Linux;
- kernels without Landlock, or with ABI 4–5;
- macOS;
- Windows;
- PyPy;
- CPython 3.14.

Where a feature is missing, the code takes the paths that the
`UnsupportedEnvironmentTest` cases simulate. Those were not run on real
hardware of that kind.

## 3. Release check: compile, 3 full runs, separate modules, CLI smoke tests

Command: `scripts/release_check.sh <python>`, as root. Each interpreter
ran 28 CLI smoke tests. All 28 passed for each. The full log for
`/usr/local/bin/python3.13` follows. For the other interpreters, the 28
`smoke ok` lines are left out and counted on the last line.

```
=== CPython 3.13.18 (/usr/local/bin/python3.13)
compileall: ok
run 1: Ran 331 tests in 70.244s -> OK (skipped=1) (exit 0)
run 2: Ran 331 tests in 68.501s -> OK (skipped=1) (exit 0)
run 3: Ran 331 tests in 67.915s -> OK (skipped=1) (exit 0)
test_strict_json module: Ran 28 tests in 8.214s -> OK (exit 0)
test_strict_json_limits module: Ran 42 tests in 12.167s -> OK (exit 0)
test_strict_json_options module: Ran 17 tests in 0.003s -> OK (exit 0)
test_plugin_security module: Ran 60 tests in 24.956s -> OK (exit 0)
test_sandbox_hardening module: Ran 32 tests in 10.114s -> OK (exit 0)
smoke ok:   version (exit 0)
smoke ok:   agents (exit 0)
smoke ok:   plugins (exit 0)
smoke ok:   run researcher --json (exit 0)
smoke ok:   researcher JSON valid
smoke ok:   pipe researcher,analyst --json (exit 0)
smoke ok:   pipe JSON valid
smoke ok:   analyst from stdin (exit 0)
smoke ok:   no result (exit 1)
smoke ok:   limit=0 rejected (exit 2)
smoke ok:   top=-1 rejected (exit 2)
smoke ok:   error JSON valid
smoke ok:   untrusted plugin refused (exit 2)
smoke ok:   legacy trust variable grants nothing (exit 2)
smoke ok:   plugins trust badjson (exit 0)
smoke ok:   plugins trust escape (exit 0)
smoke ok:   plugins inspect (exit 0)
smoke ok:   sandboxed plugin cannot read outside --root (exit 3)
smoke ok:   secret not leaked
smoke ok:   plugin non-JSON data rejected (exit 3)
smoke ok:   contract-failure JSON valid
smoke ok:   no traceback
smoke ok:   error classified agent_contract
smoke ok:   oversized --json refused (exit 3)
smoke ok:   size-refusal JSON valid
smoke ok:   size refusal classified, no partial output
smoke ok:   no traceback (size refusal)
smoke ok:   same search in text mode (exit 0)
=== overall: PASS
```

```
=== CPython 3.9.25 (/root/.local/share/uv/python/cpython-3.9-linux-x86_64-gnu/bin/python3.9)
compileall: ok
run 1: Ran 331 tests in 52.672s -> OK (skipped=1) (exit 0)
run 2: Ran 331 tests in 51.997s -> OK (skipped=1) (exit 0)
run 3: Ran 331 tests in 53.257s -> OK (skipped=1) (exit 0)
test_strict_json module: Ran 28 tests in 6.211s -> OK (exit 0)
test_strict_json_limits module: Ran 42 tests in 5.776s -> OK (exit 0)
test_strict_json_options module: Ran 17 tests in 0.004s -> OK (exit 0)
test_plugin_security module: Ran 60 tests in 20.378s -> OK (exit 0)
test_sandbox_hardening module: Ran 32 tests in 9.187s -> OK (exit 0)
=== overall: PASS
(smoke lines: 28 ok, 0 failed)
=== CPython 3.10.20 (/root/.local/share/uv/python/cpython-3.10-linux-x86_64-gnu/bin/python3.10)
compileall: ok
run 1: Ran 331 tests in 54.375s -> OK (skipped=1) (exit 0)
run 2: Ran 331 tests in 55.715s -> OK (skipped=1) (exit 0)
run 3: Ran 331 tests in 53.874s -> OK (skipped=1) (exit 0)
test_strict_json module: Ran 28 tests in 6.275s -> OK (exit 0)
test_strict_json_limits module: Ran 42 tests in 6.235s -> OK (exit 0)
test_strict_json_options module: Ran 17 tests in 0.005s -> OK (exit 0)
test_plugin_security module: Ran 60 tests in 20.547s -> OK (exit 0)
test_sandbox_hardening module: Ran 32 tests in 9.194s -> OK (exit 0)
=== overall: PASS
(smoke lines: 28 ok, 0 failed)
=== CPython 3.11.18 (/usr/bin/python3.11)
compileall: ok
run 1: Ran 331 tests in 60.102s -> OK (skipped=1) (exit 0)
run 2: Ran 331 tests in 59.850s -> OK (skipped=1) (exit 0)
run 3: Ran 331 tests in 60.987s -> OK (skipped=1) (exit 0)
test_strict_json module: Ran 28 tests in 5.797s -> OK (exit 0)
test_strict_json_limits module: Ran 42 tests in 12.870s -> OK (exit 0)
test_strict_json_options module: Ran 17 tests in 0.003s -> OK (exit 0)
test_plugin_security module: Ran 60 tests in 20.440s -> OK (exit 0)
test_sandbox_hardening module: Ran 32 tests in 9.010s -> OK (exit 0)
=== overall: PASS
(smoke lines: 28 ok, 0 failed)
=== CPython 3.12.3 (/usr/bin/python3.12)
compileall: ok
run 1: Ran 331 tests in 64.700s -> OK (skipped=1) (exit 0)
run 2: Ran 331 tests in 66.526s -> OK (skipped=1) (exit 0)
run 3: Ran 331 tests in 64.432s -> OK (skipped=1) (exit 0)
test_strict_json module: Ran 28 tests in 7.315s -> OK (exit 0)
test_strict_json_limits module: Ran 42 tests in 11.079s -> OK (exit 0)
test_strict_json_options module: Ran 17 tests in 0.003s -> OK (exit 0)
test_plugin_security module: Ran 60 tests in 24.603s -> OK (exit 0)
test_sandbox_hardening module: Ran 32 tests in 10.094s -> OK (exit 0)
=== overall: PASS
(smoke lines: 28 ok, 0 failed)
=== CPython 3.13.18 (/usr/bin/python3.13)
compileall: ok
run 1: Ran 331 tests in 67.950s -> OK (skipped=1) (exit 0)
run 2: Ran 331 tests in 67.740s -> OK (skipped=1) (exit 0)
run 3: Ran 331 tests in 67.878s -> OK (skipped=1) (exit 0)
test_strict_json module: Ran 28 tests in 7.482s -> OK (exit 0)
test_strict_json_limits module: Ran 42 tests in 11.395s -> OK (exit 0)
test_strict_json_options module: Ran 17 tests in 0.003s -> OK (exit 0)
test_plugin_security module: Ran 60 tests in 24.532s -> OK (exit 0)
test_sandbox_hardening module: Ran 32 tests in 9.813s -> OK (exit 0)
=== overall: PASS
(smoke lines: 28 ok, 0 failed)
```

## 4. Warnings as errors (`-X dev -W error`)

As root:

```
/root/.local/share/uv/python/cpython-3.9-linux-x86_64-gnu/bin/python3.9 -X dev -W error: Ran 331 tests in 56.582s  OK (skipped=1) 
/root/.local/share/uv/python/cpython-3.10-linux-x86_64-gnu/bin/python3.10 -X dev -W error: Ran 331 tests in 57.261s  OK (skipped=1) 
/usr/bin/python3.11 -X dev -W error: Ran 331 tests in 61.290s  OK (skipped=1) 
/usr/bin/python3.12 -X dev -W error: Ran 331 tests in 68.243s  OK (skipped=1) 
/usr/local/bin/python3.13 -X dev -W error: Ran 331 tests in 70.656s  OK (skipped=1) 
/usr/bin/python3.13 -X dev -W error: Ran 331 tests in 68.752s  OK (skipped=1) 
```

As `nobody` (uid 65534), from a copy of the tracked files owned by
`nobody`, with `env -i PATH=/usr/bin:/bin HOME=/nonexistent TMPDIR=/tmp`.
The uv builds live under `/root` and are not readable by `nobody`, so they
were not run this way.

```
/usr/bin/python3.11 as nobody (uid 65534) -X dev -W error: Ran 331 tests in 60.983s  OK 
/usr/bin/python3.12 as nobody (uid 65534) -X dev -W error: Ran 331 tests in 69.013s  OK 
/usr/bin/python3.13 as nobody (uid 65534) -X dev -W error: Ran 331 tests in 70.831s  OK 
/usr/local/bin/python3.13 as nobody (uid 65534) -X dev -W error: Ran 331 tests in 69.804s  OK 
```

## 5. Each module on its own

Command: `cd tests && PYTHONPATH=../src <python> -m unittest <module>`

```
/root/.local/share/uv/python/cpython-3.9-linux-x86_64-gnu/bin/python3.9 test_analyst: Ran 21 tests in 0.104s OK 
/root/.local/share/uv/python/cpython-3.9-linux-x86_64-gnu/bin/python3.9 test_cli: Ran 11 tests in 0.026s OK 
/root/.local/share/uv/python/cpython-3.9-linux-x86_64-gnu/bin/python3.9 test_fs_security: Ran 26 tests in 0.096s OK (skipped=1) 
/root/.local/share/uv/python/cpython-3.9-linux-x86_64-gnu/bin/python3.9 test_pipeline: Ran 22 tests in 2.253s OK 
/root/.local/share/uv/python/cpython-3.9-linux-x86_64-gnu/bin/python3.9 test_plugin_security: Ran 60 tests in 20.210s OK 
/root/.local/share/uv/python/cpython-3.9-linux-x86_64-gnu/bin/python3.9 test_plugins: Ran 36 tests in 6.786s OK 
/root/.local/share/uv/python/cpython-3.9-linux-x86_64-gnu/bin/python3.9 test_researcher: Ran 26 tests in 0.259s OK 
/root/.local/share/uv/python/cpython-3.9-linux-x86_64-gnu/bin/python3.9 test_sandbox_hardening: Ran 32 tests in 9.231s OK 
/root/.local/share/uv/python/cpython-3.9-linux-x86_64-gnu/bin/python3.9 test_strict_json: Ran 28 tests in 6.166s OK 
/root/.local/share/uv/python/cpython-3.9-linux-x86_64-gnu/bin/python3.9 test_strict_json_limits: Ran 42 tests in 5.982s OK 
/root/.local/share/uv/python/cpython-3.9-linux-x86_64-gnu/bin/python3.9 test_strict_json_options: Ran 17 tests in 0.004s OK 
/root/.local/share/uv/python/cpython-3.9-linux-x86_64-gnu/bin/python3.9 test_subprocess: Ran 10 tests in 1.455s OK 
/usr/local/bin/python3.13 test_analyst: Ran 21 tests in 0.088s OK 
/usr/local/bin/python3.13 test_cli: Ran 11 tests in 0.025s OK 
/usr/local/bin/python3.13 test_fs_security: Ran 26 tests in 0.087s OK (skipped=1) 
/usr/local/bin/python3.13 test_pipeline: Ran 22 tests in 2.799s OK 
/usr/local/bin/python3.13 test_plugin_security: Ran 60 tests in 25.270s OK 
/usr/local/bin/python3.13 test_plugins: Ran 36 tests in 8.752s OK 
/usr/local/bin/python3.13 test_researcher: Ran 26 tests in 0.185s OK 
/usr/local/bin/python3.13 test_sandbox_hardening: Ran 32 tests in 9.818s OK 
/usr/local/bin/python3.13 test_strict_json: Ran 28 tests in 8.185s OK 
/usr/local/bin/python3.13 test_strict_json_limits: Ran 42 tests in 12.230s OK 
/usr/local/bin/python3.13 test_strict_json_options: Ran 17 tests in 0.003s OK 
/usr/local/bin/python3.13 test_subprocess: Ran 10 tests in 1.853s OK 
```

## 6. Audit probe: the findings, re-run against 0.3.1

The same probe plugin that confirmed the findings against 0.3 (see
`STAGE_0_3_1_ASSESSMENT.md`). It is approved with **no capabilities**,
`required` enforcement, and installed outside the repository. A parent-side
UDP listener and UNIX pathname listener record what arrives
(`received: []` is their report). The probe prints `denied: <exception>`
when the call raised, and `ALLOWED: <value>` when the call returned.
For the raw system calls it uses ctypes. They return an error code instead
of raising, so `ALLOWED: errno 13` / `ALLOWED: -13` means the call
**returned EACCES**, the seccomp filter's denial. The probe cuts values
at 60 characters and exception messages at 50.

```
=== /root/.local/share/uv/python/cpython-3.9-linux-x86_64-gnu/bin/python3.9 as root
{
 "read interpreter binary /root/.local/share/uv/python/cpython-3.9.25-linux-x86_64-gnu/bin/python3.9": "denied: PermissionError: [Errno 13] Permission denied: '/root/.local/share/",
 "list /root/.local/share/uv/python/cpython-3.9-linux-x86_64-gnu/include": "denied: PermissionError: [Errno 13] Permission denied: '/root/.local/share/",
 "list /usr/share/doc": "denied: PermissionError: [Errno 13] Permission denied: '/usr/share/doc'",
 "list /usr/bin": "denied: PermissionError: [Errno 13] Permission denied: '/usr/bin'",
 "read /etc/passwd": "denied: PermissionError: [Errno 13] Permission denied: '/etc/passwd'",
 "UDP sendto 127.0.0.1": "denied: PermissionError: [Errno 13] Permission denied",
 "UNIX pathname connect": "denied: PermissionError: [Errno 13] Permission denied",
 "socketpair(DGRAM)+sendto path": "denied: PermissionError: [Errno 13] Permission denied",
 "raise RLIMIT_AS hard limit": "denied: ValueError: not allowed to raise maximum limit",
 "fork": "denied: PermissionError: [Errno 13] Permission denied",
 "euid": 0,
 "io_uring_setup": "ALLOWED: errno 13",
 "x32 socket(AF_INET,DGRAM)": "ALLOWED: errno 13",
 "i386 getpid via int 0x80 (pid=17357)": "ALLOWED: -13",
 "thread": "ALLOWED: [1]",
 "capabilities": "ALLOWED: {'effective': '0x0', 'permitted': '0x0', 'inheritable': '0x0",
 "stdlib battery": "ALLOWED: ['2d711642', 'OpenSSL 3.5.4 3', 1, 12, True, '0.333', 'b', 4",
 "zoneinfo": "ALLOWED: Europe/Paris",
 "socketpair(STREAM)": "ALLOWED: b'x'"
}
received: []
=== /usr/local/bin/python3.13 as root
{
 "read interpreter binary /usr/local/bin/python3.13": "denied: PermissionError: [Errno 13] Permission denied: '/usr/local/bin/pyth",
 "list /usr/local/include": "denied: PermissionError: [Errno 13] Permission denied: '/usr/local/include'",
 "list /usr/share/doc": "denied: PermissionError: [Errno 13] Permission denied: '/usr/share/doc'",
 "list /usr/bin": "denied: PermissionError: [Errno 13] Permission denied: '/usr/bin'",
 "read /etc/passwd": "denied: PermissionError: [Errno 13] Permission denied: '/etc/passwd'",
 "UDP sendto 127.0.0.1": "denied: PermissionError: [Errno 13] Permission denied",
 "UNIX pathname connect": "denied: PermissionError: [Errno 13] Permission denied",
 "socketpair(DGRAM)+sendto path": "denied: PermissionError: [Errno 13] Permission denied",
 "raise RLIMIT_AS hard limit": "denied: ValueError: not allowed to raise maximum limit",
 "fork": "denied: PermissionError: [Errno 13] Permission denied",
 "euid": 0,
 "io_uring_setup": "ALLOWED: errno 13",
 "x32 socket(AF_INET,DGRAM)": "ALLOWED: errno 13",
 "i386 getpid via int 0x80 (pid=17376)": "ALLOWED: -13",
 "thread": "ALLOWED: [1]",
 "capabilities": "ALLOWED: {'effective': '0x0', 'permitted': '0x0', 'inheritable': '0x0",
 "stdlib battery": "ALLOWED: ['2d711642', 'OpenSSL 3.5.9 2', 1, 12, True, '0.333', 'b', 4",
 "zoneinfo": "ALLOWED: Europe/Paris",
 "socketpair(STREAM)": "ALLOWED: b'x'"
}
received: []
=== /usr/bin/python3.11 as nobody
{
 "read interpreter binary /usr/bin/python3.11": "denied: PermissionError: [Errno 13] Permission denied: '/usr/bin/python3.11",
 "list /usr/include": "denied: PermissionError: [Errno 13] Permission denied: '/usr/include'",
 "list /usr/share/doc": "denied: PermissionError: [Errno 13] Permission denied: '/usr/share/doc'",
 "list /usr/bin": "denied: PermissionError: [Errno 13] Permission denied: '/usr/bin'",
 "read /etc/passwd": "denied: PermissionError: [Errno 13] Permission denied: '/etc/passwd'",
 "UDP sendto 127.0.0.1": "denied: PermissionError: [Errno 13] Permission denied",
 "UNIX pathname connect": "denied: PermissionError: [Errno 13] Permission denied",
 "socketpair(DGRAM)+sendto path": "denied: PermissionError: [Errno 13] Permission denied",
 "raise RLIMIT_AS hard limit": "denied: ValueError: not allowed to raise maximum limit",
 "fork": "denied: PermissionError: [Errno 13] Permission denied",
 "euid": 65534,
 "io_uring_setup": "ALLOWED: errno 13",
 "x32 socket(AF_INET,DGRAM)": "ALLOWED: errno 13",
 "i386 getpid via int 0x80 (pid=17395)": "ALLOWED: -13",
 "thread": "ALLOWED: [1]",
 "capabilities": "ALLOWED: {'effective': '0x0', 'permitted': '0x0', 'inheritable': '0x0",
 "stdlib battery": "ALLOWED: ['2d711642', 'OpenSSL 3.0.13 ', 1, 12, True, '0.333', 'b', 4",
 "zoneinfo": "ALLOWED: Europe/Paris",
 "socketpair(STREAM)": "ALLOWED: b'x'"
}
received: []
=== /usr/bin/python3.13 as nobody
{
 "read interpreter binary /usr/bin/python3.13": "denied: PermissionError: [Errno 13] Permission denied: '/usr/bin/python3.13",
 "list /usr/include": "denied: PermissionError: [Errno 13] Permission denied: '/usr/include'",
 "list /usr/share/doc": "denied: PermissionError: [Errno 13] Permission denied: '/usr/share/doc'",
 "list /usr/bin": "denied: PermissionError: [Errno 13] Permission denied: '/usr/bin'",
 "read /etc/passwd": "denied: PermissionError: [Errno 13] Permission denied: '/etc/passwd'",
 "UDP sendto 127.0.0.1": "denied: PermissionError: [Errno 13] Permission denied",
 "UNIX pathname connect": "denied: PermissionError: [Errno 13] Permission denied",
 "socketpair(DGRAM)+sendto path": "denied: PermissionError: [Errno 13] Permission denied",
 "raise RLIMIT_AS hard limit": "denied: ValueError: not allowed to raise maximum limit",
 "fork": "denied: PermissionError: [Errno 13] Permission denied",
 "euid": 65534,
 "io_uring_setup": "ALLOWED: errno 13",
 "x32 socket(AF_INET,DGRAM)": "ALLOWED: errno 13",
 "i386 getpid via int 0x80 (pid=17414)": "ALLOWED: -13",
 "thread": "ALLOWED: [1]",
 "capabilities": "ALLOWED: {'effective': '0x0', 'permitted': '0x0', 'inheritable': '0x0",
 "stdlib battery": "ALLOWED: ['2d711642', 'OpenSSL 3.0.13 ', 1, 12, True, '0.333', 'b', 4",
 "zoneinfo": "ALLOWED: Europe/Paris",
 "socketpair(STREAM)": "ALLOWED: b'x'"
}
received: []
```

The same probe against Stage 0.3 (commit `a5f491d`), as recorded in the
assessment: the interpreter binary, `/usr/include`, `/usr/share/doc` and
`/usr/bin` were **readable**. UDP, UNIX pathname and datagram-socketpair
messages **arrived** at the listener. `fork` **succeeded** as root. Root
kept 40 capabilities. `/etc/passwd` was already denied in 0.3.

## 7. Reply parsing: peak memory and time

A scratch benchmark script (not part of the release) gives each reply to
the parent-side parsing step as `exchange()` holds it: a `bytearray`
filled from the pipe. For 0.3 that is `parse_response(bytes(out))`; for
0.3.1, `_decode_and_parse(out)`. It records the peak Python heap
allocation with `tracemalloc` (MB = 10^6 bytes) and the wall time.

Before (Stage 0.3, `a5f491d`):

```
hostile: 64 MiB of small ints             64.0 MiB  accepted                                                               peak    491 MB   12.48 s
hostile: 64 MiB of nulls                  64.0 MiB  accepted                                                               peak    314 MB    0.22 s
hostile: 64 MiB of empty strings          64.0 MiB  accepted                                                               peak    382 MB    0.42 s
hostile: unterminated escaped string      64.0 MiB  rejected: malformed worker response: Unterminated string starting at   peak    241 MB    0.19 s
hostile: 64 MiB of [ (nesting)            64.0 MiB  rejected: malformed worker response: maximum recursion depth exceede   peak    202 MB    0.06 s
valid: 1,000,000 ints in data              7.5 MiB  accepted                                                               peak     60 MB    0.78 s
valid: 10M-char comma output               9.5 MiB  accepted                                                               peak     40 MB    0.01 s
hostile: 4.1M strings, then ints          64.0 MiB  accepted                                                               peak    459 MB   10.31 s
```

After (Stage 0.3.1):

```
hostile: 64 MiB of small ints             64.0 MiB  rejected: malformed worker response: more than 2065536 JSON values     peak    201 MB    0.61 s
hostile: 64 MiB of nulls                  64.0 MiB  rejected: malformed worker response: more than 2065536 JSON values     peak    201 MB    0.58 s
hostile: 64 MiB of empty strings          64.0 MiB  rejected: malformed worker response: more than 2065536 JSON values     peak    134 MB    0.29 s
hostile: 4.1M strings, then ints          64.0 MiB  rejected: malformed worker response: more than 2065536 JSON values     peak    251 MB    2.07 s
hostile: unterminated escaped string      64.0 MiB  rejected: malformed worker response: Unterminated string starting at   peak    134 MB    0.27 s
hostile: 64 MiB of [ (nesting)            64.0 MiB  rejected: malformed worker response: more than 2065536 JSON values     peak    134 MB    0.48 s
valid: 1,000,000 ints in data              7.5 MiB  accepted                                                               peak     44 MB    0.81 s
valid: 10M-char comma output               9.5 MiB  accepted                                                               peak     20 MB    0.05 s
```

For every hostile reply, peak allocation stays under 4× the reply size
(at most 251 MB for 64 MiB, the cap). It no longer grows with the number
of values: a reply with more values than the budget is rejected before
any value is built. A valid reply still builds its values, so its peak can
exceed 4× its size (44 MB for the 7.5 MiB, 1,000,000-integer reply). That
cost is bounded by the value budget, not by the byte cap.
`test_peak_memory_for_rejected_hostile_reply_is_bounded` asserts the 4×
bound with `tracemalloc`. Valid
replies parse as before.

## 8. Mutation check: does the suite notice a fake defence?

Each mutation changed one line or block in `src/`. Then
`test_sandbox_hardening` and `test_plugin_security` were run as root with
CPython 3.13, and the file was restored from a backup. The release runs
above are of the committed source (`f958c79`). `git status` shows no
change under `src/`.

```
[M1 grant interpreter prefixes again (0.3 behaviour)] FAILED (failures=3) :: test_derived_allowlist_contains_no_prefix_or_system_tree test_installation_prefixes_are_not_granted test_unrelated_system_files_are_denied 
[M2 seccomp reports success without installing] FAILED (failures=8) :: test_io_uring_x32_and_i386_entry_points_denied test_process_creation_denied_for_every_uid test_tcp_with_network_capability test_tcp_without_network_capability test_udp_denied_even_with_network test_udp_denied_without_network test_unix_sockets_denied 
[M3 capability drop reports success without dropping] FAILED (failures=1) :: test_no_capabilities_in_the_worker 
[M4 no pre-parse value budget] FAILED (failures=2, errors=3) :: test_deep_nesting_rejected test_too_many_strings_rejected_without_materializing test_too_many_values_rejected_before_parsing test_forged_oversized_reply_is_a_protocol_failure test_peak_memory_for_rejected_hostile_reply_is_bounded 
[M5 seccomp allows UDP when network is granted] FAILED (failures=1) :: test_udp_denied_even_with_network 
(an earlier M6 attempt did not apply its edit and is discarded)
[M6 seccomp allows any AF_UNIX socketpair type] FAIL: test_unix_sockets_denied FAIL: test_unix_sockets_denied FAILED 
```

- Every mutation was detected.
- In M2, the TCP tests fail too, because with seccomp absent a
  no-`network` socket can be created. The port is still denied by
  Landlock.
- M3 can only be detected when the tests run as root. As `nobody`, there
  are no capabilities to drop.
- The discarded first M6 attempt left the source unchanged. Its passing
  result says nothing about the tests, so it is not counted.

## 9. Startup cost

Median of 10 runs of `xx run <agent> "a b c"`: a built-in, then a
no-capability plugin (`required`, full sandbox):

```
/usr/local/bin/python3.13 built-in analyst median of 10: 0.101 s
/usr/local/bin/python3.13 plugin hello median of 10: 0.409 s
/root/.local/share/uv/python/cpython-3.9-linux-x86_64-gnu/bin/python3.9 built-in analyst median of 10: 0.071 s
/root/.local/share/uv/python/cpython-3.9-linux-x86_64-gnu/bin/python3.9 plugin hello median of 10: 0.310 s
```

This is the same as the 0.3 figure (about 0.4 s against 0.1 s).

## 10. Two 0.3 defects found during the remediation

A plugin with no capabilities calls `os.urandom(4)` and starts one thread.
It ran against the 0.3 source (`a5f491d`) and the 0.3.1 source, from
`/tmp`, with `required` enforcement:

```
xx 0.3.0 /root/.local/share/uv/python/cpython-3.9-linux-x86_64-gnu/bin/python3.9 as root: urandom FAIL NotImplementedError: /dev/urandom (or equivalent) not found; thread ok
xx 0.3.1 /root/.local/share/uv/python/cpython-3.9-linux-x86_64-gnu/bin/python3.9 as root: urandom ok 4; thread ok
xx 0.3.0 /usr/bin/python3.11 as nobody: urandom ok 4; thread FAIL RuntimeError: can't start new thread
xx 0.3.1 /usr/bin/python3.11 as nobody: urandom ok 4; thread ok
```

- **`os.urandom`:** the uv-built interpreters read `/dev/urandom`, which
  0.3 didn't allow. 0.3.1 lists it as an optional runtime path.
- **Threads:** for a non-root user, `RLIMIT_NPROC=0` also forbids threads.
  0.3.1 sets that limit only where seccomp is unavailable. Where seccomp is
  available, it blocks process creation instead and leaves threads alone.

## 11. Fresh install from the release archive

The archive was built with `git archive` from `f9d8aed`, the commit before
this section was added. It was extracted into an empty directory. Checks
on the archive:
- its file list equals `git ls-files` (48 files);
- it has no `__pycache__`, `.pyc`, `egg-info`, virtual environment or
  editor files;
- `src/` and `tests/` are identical to the repository.

It was installed with `pip install <dir>` into new virtual environments,
and `xx` was run from `/`. Then `scripts/release_check.sh` ran from the
extracted tree. The 28 `smoke ok` lines per interpreter are left out.
`overall: PASS` requires all of them.

```
CPython 3.9.25 (/root/.local/share/uv/python/cpython-3.9-linux-x86_64-gnu/bin/python3.9): pip install from archive: exit 0
CPython 3.9.25: xx --version -> xx 0.3.1
CPython 3.9.25: xx agents -> exit 0
CPython 3.9.25: xx plugins -> no plugins installed in entry-point group xxagi.agents
CPython 3.13.18 (/usr/local/bin/python3.13): pip install from archive: exit 0
CPython 3.13.18: xx --version -> xx 0.3.1
CPython 3.13.18: xx agents -> exit 0
CPython 3.13.18: xx plugins -> no plugins installed in entry-point group xxagi.agents
release_check.sh from the extracted archive:
=== CPython 3.9.25 (/root/.local/share/uv/python/cpython-3.9-linux-x86_64-gnu/bin/python3.9)
compileall: ok
run 1: Ran 331 tests in 56.411s -> OK (skipped=1) (exit 0)
run 2: Ran 331 tests in 53.434s -> OK (skipped=1) (exit 0)
run 3: Ran 331 tests in 53.230s -> OK (skipped=1) (exit 0)
test_strict_json module: Ran 28 tests in 6.337s -> OK (exit 0)
test_strict_json_limits module: Ran 42 tests in 6.000s -> OK (exit 0)
test_strict_json_options module: Ran 17 tests in 0.004s -> OK (exit 0)
test_plugin_security module: Ran 60 tests in 20.123s -> OK (exit 0)
test_sandbox_hardening module: Ran 32 tests in 9.246s -> OK (exit 0)
=== overall: PASS
=== CPython 3.13.18 (/usr/local/bin/python3.13)
compileall: ok
run 1: Ran 331 tests in 70.263s -> OK (skipped=1) (exit 0)
run 2: Ran 331 tests in 67.148s -> OK (skipped=1) (exit 0)
run 3: Ran 331 tests in 68.172s -> OK (skipped=1) (exit 0)
test_strict_json module: Ran 28 tests in 8.082s -> OK (exit 0)
test_strict_json_limits module: Ran 42 tests in 12.204s -> OK (exit 0)
test_strict_json_options module: Ran 17 tests in 0.003s -> OK (exit 0)
test_plugin_security module: Ran 60 tests in 25.447s -> OK (exit 0)
test_sandbox_hardening module: Ran 32 tests in 10.732s -> OK (exit 0)
=== overall: PASS
```

This install test used the archive of `f9d8aed`. Later commits add the CI
workflow (§12), its gate script and documentation. They don't change
`src/` or `tests/`.

## 12. Independent CI verification (GitHub-hosted runners)

Workflow: `.github/workflows/security-verification.yml`. Gate:
`scripts/security_verify.py`. It runs on a fresh `ubuntu-24.04` x86_64
runner, using its system CPython 3.12.3. The only actions used are
`actions/checkout` and `actions/upload-artifact`, pinned to commits.

Each run does the following:
1. Checks the prerequisites. Each one is a hard failure:
   - Linux x86_64;
   - Landlock ABI ≥ 4;
   - seccomp filter support;
   - `no_new_privs`;
   - the privilege context: the runner user with `CapEff` 0; root with
     capabilities.
2. Runs `test_sandbox_hardening` and `test_plugin_security`. The gate fails
   unless all of these hold:
   - exactly 92 tests ran;
   - 0 failures and 0 errors;
   - **0 skipped**;
   - 0 unexpected successes.

It does this twice: once as the unprivileged runner user, and once as root.
The complete output is kept as an artifact for 90 days.

The gate was checked locally both ways:
- With Landlock faked as ABI 3, the prerequisite step fails.
- In that same faked setup, plain `unittest` reports `OK (skipped=30)`,
  but the gate fails it: `30 skipped; 62 passed, not 92`.

**Runner facts** (from the runs below):

| | push run | pull_request run |
|---|---|---|
| kernel | `7.0.0-1020-azure` | `7.0.0-1018-aws` |
| LSM list | `lockdown,capability,landlock,yama,apparmor,bpf,ima,evm` | same |
| Landlock ABI | 8 | 8 |
| seccomp filter | supported | supported |
| unprivileged context | uid 1001, `CapEff 0000000000000000` | same |
| root context | uid 0, `CapEff 000001ffffffffff` (**includes `CAP_SYS_RESOURCE`**) | same |

Root on these runners holds `CAP_SYS_RESOURCE`, unlike root in the
development container (§0). So the original 0.3 bypass, root raising its
own hard limits, had its full precondition here. The following passed as
root:
- `test_hard_limits_cannot_be_raised`;
- `test_no_capabilities_in_the_worker`;
- `test_process_creation_denied_for_every_uid`.

ABI 8 also means `test_cannot_signal_the_cli_process` (needs ABI ≥ 6) ran.
It wasn't skipped.

**Results**, commit `1b6cc08`, both runs `success`:

```
run 50560682750 (push, 7.0.0-1020-azure)
Ran 92 tests in 29.279s
OK
SECURITY VERIFICATION PASSED: 92/92 enforcement tests ran and passed, 0 skipped (unprivileged)
Ran 92 tests in 28.703s
OK
SECURITY VERIFICATION PASSED: 92/92 enforcement tests ran and passed, 0 skipped (root)

run 50560688318 (pull_request, 7.0.0-1018-aws)
Ran 92 tests in 31.256s
OK
SECURITY VERIFICATION PASSED: 92/92 enforcement tests ran and passed, 0 skipped (unprivileged)
Ran 92 tests in 31.026s
OK
SECURITY VERIFICATION PASSED: 92/92 enforcement tests ran and passed, 0 skipped (root)
```

Each run's log has 184 `... ok` lines (92 × 2 contexts). No line ends in
`skipped`, `FAIL` or `ERROR`.

**Earlier runs that failed**, kept as evidence:
- **Runs 50560076456 and 50560076506** (`99f5cb6`):
  - Unprivileged: 92/92 passed with 0 skips. The step then failed because
    the gate script wrote its summary to a relative path after changing
    into `tests/`. That was a script bug, fixed in `1b6cc08`.
  - Root: **47 failures and 5 errors.** All of them were `required path
    '/home/runner/work/xx-agi/xx-agi/…' unavailable: Permission denied`.
    The worker drops `CAP_DAC_OVERRIDE` and `CAP_DAC_READ_SEARCH`, so root
    without them can't enter the checkout under `/home/runner` (mode
    0750). The worker fails closed. The same failure was reproduced
    locally (47 failures and 5 errors) with the repository inside a 0750
    directory owned by `nobody`.
  - This is the actual behaviour of 0.3.1. It is now documented in
    SECURITY_MODEL §6.3 and PLUGINS. The root job now runs from a
    root-owned copy in `/opt`, as a root installation would. Tests and
    enforcement code were not changed.
- **Runs 50560400132 and 50560403558** (`203ca91`): root passed 92/92
  with 0 skips. Unprivileged ran 92/92 OK, then hit the same summary-path
  script bug.

## 13. Release archive provenance

A record can't contain the IDs of CI runs on its own commit. Those runs
start only after the commit is pushed. So this file names runs on earlier
commits, and the release archive is tied to its exact commit in another
way:

- **The archive names its commit.** `git archive` writes the commit ID into
  the ZIP comment. `unzip -z XX-AGI-Stage-0.3.1-Audit-Remediation.zip`
  prints the full commit hash of the branch `claude/stage-0.3.1-audit-remediation`
  it was built from.
- **CI runs on that commit.** The `security-verification` workflow runs
  on every push to the branch. The run for the archive's commit is listed
  at `https://github.com/mariosmith666/xx-agi/actions`, with that commit
  as its head.
- **Contents can be checked without trusting the builder.** Clone the
  repository, check out the commit from the ZIP comment, and `diff -r` the
  checkout against the extracted archive. The archive holds the tracked
  files only, with no `.git` folder.
- **What the CI evidence in §12 covers.** The §12 runs are on `1b6cc08`.
  Every commit after it changes documentation only (`docs/TEST_RESULTS.md`,
  `docs/STAGE_0_3_1_REPORT.md`). `src/`, `tests/`, `scripts/` and the
  workflow are byte-identical to `1b6cc08`. Check with
  `git diff --stat 1b6cc08 <commit> -- src tests scripts .github`, which
  prints nothing.
- **Earlier archives are superseded.** Archives with SHA-256
  `6a02c6b7…` (Stage 0.3), `887fcccb…` (commit `425b745`) and
  `a4fe6d85…` (commit `00d4357`) are superseded by the one built from the
  commit that adds this section.

**An environment without Landlock** (ABI 0) gives `61 passed, 31 skipped`
from `scripts/security_verify.py`, and the gate reports FAILED. That is
expected, and it was reproduced here by faking ABI 0. ABI 1–3 gives
`62 passed, 30 skipped`. `test_old_landlock_without_tcp_rules_is_not_enough`
needs Landlock to exist at all, but needs no particular ABI. A pass needs
ABI ≥ 6 and seccomp on x86_64 (§12).

