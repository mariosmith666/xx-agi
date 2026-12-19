# Stage 0.3 — Plugin Security, Isolation and Trust Architecture

Baseline: Stage 0.2.2.1, commit `129a7b0` (unchanged). Branch:
`claude/stage-0.3-plugin-isolation`. Pre-implementation findings:
[STAGE_0_3_ASSESSMENT.md](STAGE_0_3_ASSESSMENT.md).

## 1. Executive summary

In 0.2.2.1, a trusted plugin was imported into the CLI process. It could
read and write any of the user's files, see every environment variable, see
earlier pipeline results, corrupt `--json` output, replace the CLI's own
validator, end the process with exit status 0, or hang it forever (all
reproduced; assessment §3). Trust was a name in an environment variable.

Stage 0.3 makes three changes:

1. **Explicit, pinned trust.** A plugin runs only after
   `xx plugins trust NAME`. The approval pins the entry point, the
   distribution and a SHA-256 fingerprint of the plugin's files, and grants
   exactly the capabilities its static manifest declares. Discovery and
   inspection never run plugin code. Trust is checked when the plugin is
   registered and again immediately before every run.
2. **Process isolation.** Every plugin call runs in a fresh worker process
   (`python -I -S -B`). It gets a minimal environment, CPU, memory, file and
   process limits, and a wall-clock timeout, and talks to the CLI only
   through a size-bounded strict JSON protocol. The CLI re-validates
   everything it receives. Crashes, hangs, garbage and forged replies fail
   that agent only. Three consecutive failures quarantine the plugin.
3. **Kernel-enforced confinement on Linux.** Before the plugin is imported,
   the worker applies a Landlock ruleset: read-only access to the Python
   installation, import path and system libraries; read/write only to
   granted directories; execute nowhere; TCP connect only to granted ports;
   TCP bind nowhere; signals and abstract sockets scoped (ABI ≥ 6). If the
   kernel can't enforce this, the plugin is refused, unless it was approved
   with `--best-effort`.

Built-in agents, the CLI commands, `-o` rules, JSON shapes and exit codes
for built-ins are unchanged. Where Landlock isn't available (non-Linux,
Linux older than 6.7), plugins are **not** sandboxed. The docs say so, and
`required` enforcement, the default, refuses to run them there.

## 2. Architecture changes

| Module | Role |
|---|---|
| `capabilities.py` (new) | Capability names, descriptions, and how each is enforced |
| `plugin_config.py` (new) | Config directory; trust file, state file, audit log; strict parsing, owner and permission checks, atomic `0600` writes |
| `integrity.py` (new) | Entry-point parsing; locating a module **without importing** it (`PathFinder` per component); manifest; fingerprint |
| `sandbox.py` (new) | Landlock via `ctypes` syscalls (ABI 1–7), `PR_SET_NO_NEW_PRIVS`, `setrlimit` |
| `worker.py` (new) | Child side: protocol fd separation, limits, Landlock, then import/describe/run |
| `isolation.py` (new) | Parent side: spawn with fixed argv, non-blocking I/O, timeouts, size caps, kill process group, cleanup, reply parsing |
| `plugin_admin.py` (new) | `xx plugins inspect/trust/disable/revoke/reset` |
| `registry.py` (rewritten) | Static checks → lazy registration (`describe` in a worker) → execution recheck → sandboxed `run` → parent validation → failure accounting |
| `cli.py` | `plugins` subcommands; plugin registration on first use; worker diagnostics under `--debug` |
| `agent.py` | `Context.temp_dir`, `Context.output_dir`; `Context.root` optional; `AgentFailure.diagnostics` and new kinds |

Execution flow and the protocol are documented in
[ARCHITECTURE.md](ARCHITECTURE.md) ("Plugin execution").

**Isolation design trade-off.** The options were in-process checks (not a
boundary), a subprocess alone (contains crashes but not file or network
access), subprocess plus Landlock (kernel-enforced, unprivileged,
stdlib-only, Linux-only), and separate users, seccomp or containers
(stronger, but need privileges, hand-written BPF or external runtimes). I
selected subprocess plus Landlock, with `required` enforcement by default.
`isolation.exchange` and `sandbox.apply_landlock` are the extension points
for a stronger backend.

**Trust storage trade-off.** The environment variable can't pin identity
or express permissions. Signatures need key distribution and revocation
this project can't maintain. I selected a per-user trust file with a
pinned content hash, with the hash's limits documented
([SECURITY_MODEL.md](SECURITY_MODEL.md) §7).

## 3. Security improvements (0.2.2.1 → 0.3, same probes)

| Probe by a trusted plugin | 0.2.2.1 | 0.3 (Linux, Landlock ABI 7) |
|---|---|---|
| Code runs on every CLI call (`xx run analyst`) | yes | no: only when the plugin is used or listed |
| Read a file outside `--root` | yes | `PermissionError` (Landlock) |
| Write a file anywhere / modify itself / modify its approval | yes | `PermissionError`; also `RLIMIT_FSIZE=0` without a write capability |
| Environment variables visible | 200 | 4 (`HOME`, `LC_ALL`, `PATH`, `TMPDIR`) |
| `ctx.history` (earlier results) | visible | empty |
| `print()` corrupts `--json` | yes | goes to diagnostics; JSON intact |
| Replace the CLI's validator | yes | impossible: separate process; reply validated in the parent |
| `os._exit(0)` looks like success | exit 0, empty output | `agent_protocol`, exit 3 |
| Hang / CPU spin | forever | `agent_timeout`, worker group killed |
| `SIGSEGV` | CLI crash | `agent_crash` (signal named), exit 3 |
| 4 GiB allocation | succeeds or OOM | `MemoryError` (`RLIMIT_AS`) |
| Signal the parent | allowed | `EPERM` (Landlock scope, ABI ≥ 6) |
| Run a program | yes | denied: `EAGAIN` from `RLIMIT_NPROC=0` (non-root); `EACCES` from Landlock execute rule (everyone) |
| TCP connect to a local port | yes | `EACCES` unless the port is granted |
| Forged reply with `1e999` | n/a | `agent_contract` |
| Package replaced under the same name | still trusted | `rejected`: fingerprint differs |
| Stale `.pyc` next to approved source | would run | changes fingerprint → `rejected` |
| Repeated failure | runs every time | quarantined after 3 |

Not improved: UDP and pathname UNIX sockets, reads of anything on the
import path, and everything when Landlock is unavailable and
`--best-effort` was chosen. See §8.

## 4. Breaking changes and migration

| Change | Justification | Migration |
|---|---|---|
| `XXAGI_TRUSTED_PLUGINS` grants nothing; a warning is printed | It trusted a name, not code | `xx plugins trust NAME` |
| A manifest is required | Capabilities must be declared statically | Ship `xxagi_plugin.json` ([PLUGINS.md](PLUGINS.md) §1.3) |
| Plugins run in a worker: `ctx.history` empty, `ctx.root` only with `read_root`, `ctx.options` only own options | Data minimization; least privilege | Declare `read_root`; pass data through the task text |
| Only `IntOption` / `ChoiceOption` | Specs must cross the process boundary as data | Use those two |
| Plugin stdout goes to diagnostics | Output integrity | Return text in `Result.output` |
| A trusted plugin that fails to load is `agent_init` (exit 3), not an unknown agent (exit 2) | It's a failure of an approved component, not a typo | Scripts checking exit 2 for this case |
| New JSON error types `agent_timeout/crash/protocol/sandbox/unavailable/blocked` | Classify worker failures | Treat unknown `agent_*` types as failures |
| `load_registry(trusted=...)` ignored | Trust comes only from the trust file | Use the trust file |

Configuration behaviour change, documented as a security correction: plugin
trust moved from the environment to `$XXAGI_CONFIG_DIR` /
`$XDG_CONFIG_HOME/xxagi` / `~/.config/xxagi`.

## 5. Files changed

Source: `src/xxagi/{capabilities,plugin_config,integrity,sandbox,worker,isolation,plugin_admin}.py`
(new), `registry.py`, `cli.py`, `agent.py`, `__init__.py` (0.3.0),
`pyproject.toml` (0.3.0).

Tests: `tests/test_plugin_security.py` (new), `tests/helpers.py`, and
updates with written justification to `test_plugins.py`,
`test_pipeline.py`, `test_strict_json.py`, `test_strict_json_limits.py`
and `test_subprocess.py` (§6).

Scripts: `scripts/release_check.sh` (isolated config dir; trust, inspect
and sandbox smoke tests; runs the security module separately).

Docs: `README.md`, `docs/ARCHITECTURE.md`, `docs/SECURITY_MODEL.md`,
`docs/PLUGINS.md` (new), `docs/STAGE_0_3_ASSESSMENT.md` (new),
`docs/STAGE_0_3_REPORT.md` (new), `docs/TEST_RESULTS.md`.

No dependencies were added. No test was removed or skipped to get a pass.

## 6. Tests added and changed

**New: `tests/test_plugin_security.py` (60 tests).**

| Class | Tests | Covers |
|---|---|---|
| `TrustModelTest` | 11 | discoverable ≠ trusted; legacy variable; disabled; exact grants; hand-edited and inconsistent records; declared but ungranted; invalid, insecure and symlinked trust files; audit log; built-in shadowing |
| `IdentityIntegrityTest` | 10 | duplicate names; tampered file, new file, changed entry point, changed distribution, change and revocation between registration and execution, stale bytecode, entry-point forms, fingerprint determinism |
| `ManifestTest` | 3 | malformed manifests, missing/symlinked/oversized manifest files, unsupported API |
| `CapabilityEnforcementTest` (needs Landlock ABI ≥ 4) | 12 | minimal context; reads outside root, through symlinks, without `read_root`; writes without capability; self/approval modification; `write_output` confinement; temp storage privacy and removal; fork + exec; exec alone; signalling the CLI (ABI ≥ 6); TCP per port |
| `FailureContainmentTest` | 17 | stdout separation; timeout and cleanup, CPU spin, memory, crash, exit without reply, forged/garbage replies, oversized reply, diagnostics flood, input errors not counted, quarantine and reset, success resets, failing registration, invalid state file, worker unavailable, CLI survival, no leftover directories |
| `ProtocolParsingTest` | 2 | malformed messages; clipped error messages |
| `SandboxFailClosedTest` | 3 | `required` refuses before import; ABI < 4 isn't enough; `best_effort` runs |
| `BuiltinRegressionTest` | 2 | built-ins start no workers; built-in history still shared |

**Mutation check.** With `sandbox.apply_landlock` changed to report
enforcement without applying it, `test_plugin_security` has 16 failures in
13 tests: every Landlock-dependent enforcement test, including the plugin
overwriting its own source and its trust record, and the 3 fail-closed
tests. The change was then reverted, and `git status` shows no diff.

**Changed existing tests**, each with an in-code comment:

- `test_pipeline`: plugin `ctx.history` is now `[0, 0, 0]` (data minimization).
- `test_plugins`: the untrusted hint names `xx plugins trust`. A missing
  module is found statically ("rejected … not found"), not by an import
  error. A broken trusted plugin no longer affects `xx run analyst`, warns
  in `xx agents`, and is `agent_init` (exit 3) when run. The metaclass test
  uses a real module.
- `test_strict_json`: the cross-step mutation attack can't happen across
  processes. The test now asserts exit 0 with the validated value, plus the
  in-process check still raising.
- `test_strict_json_limits`: uses the trust helper.
- `test_subprocess`: approval through `xx plugins trust`. The import-time
  write is denied in the worker. New `test_legacy_trust_variable_grants_nothing`.

Test count: 238 → 299.

## 7. Full test results

See [TEST_RESULTS.md](TEST_RESULTS.md) for verbatim logs. Summary:

| Run | 3.9.25 | 3.10.20 | 3.11.18 | 3.12.3 | 3.13.18 |
|---|---|---|---|---|---|
| `release_check.sh`: compile, 3 × full suite, separate modules, 28 CLI smoke checks (root) | PASS, 299 OK (skipped=1) ×3 | PASS ×3 | PASS ×3 | PASS ×3 | PASS ×3 |
| `-X dev -W error`, full suite (root) | 299 OK (skipped=1) | 299 OK (skipped=1) | 299 OK (skipped=1) | 299 OK (skipped=1) | 299 OK (skipped=1) |
| `-X dev -W error`, full suite as `nobody` | not run (interpreter under `/root`) | not run (same) | 299 OK | 299 OK | 299 OK |
| Each of the 11 modules alone | all OK | not run | not run | not run | all OK |
| Fresh install from the release archive (pip into new venv, release_check from the extracted tree) | PASS | not run | not run | not run | PASS |

The 1 skip as root is the `chmod 000` test. The first `nobody` run found a
test expectation that was too narrow, fixed in `d4d61df` (TEST_RESULTS §3).
Not tested: kernels without Landlock or with ABI 4–5, macOS, Windows, PyPy,
3.14.

## 8. Known limitations

- **Linux + Landlock only** for confinement. Kernel ≥ 5.13 restricts files,
  ≥ 6.7 adds TCP (required by default), and ≥ 6.12 adds signal and
  abstract-socket scoping. macOS is untested, and Windows is unsupported for
  plugins.
- **Not covered by Landlock:** UDP, pathname UNIX sockets, reads anywhere on
  the import path, and the Python installation.
- **`--best-effort`** gives process separation and resource limits only.
- **Root:** `RLIMIT_NPROC` is ignored. Landlock still denies execution.
- **Startup:** about 0.4 s per plugin invocation (median of 10, describe +
  run) against 0.1 s for a built-in.
- **Hostile reply parsing in the parent:** measured peak of 356 MB and
  14.5 s for a 64 MiB reply of small integers.
- **Fingerprint scope:** the plugin root only, not its dependencies.
- **Concurrency:** parallel CLI invocations may lose failure-count updates.
  The files stay valid.
- **Successful runs** aren't written to the audit log.
- Plugin options are limited to `IntOption` and `ChoiceOption`.

## 9. Remaining risks

Listed with impact in [SECURITY_MODEL.md](SECURITY_MODEL.md) §8. The most
significant:

1. Exfiltration over UDP (for example DNS) by an approved plugin.
2. Secrets readable on the import path.
3. Time-of-check/time-of-use between hashing and import, for someone who
   can already write site-packages.
4. A user approving with `--best-effort` without realizing it removes
   confinement. `inspect` and the approval output show it.
5. Hash ≠ authenticity: approval is only as good as the user's review of
   the files.
6. Install-time code (`pip install`) is outside the model.

## 10. Recommended next milestone

**Stage 0.4 — Close the network and read gaps.** Run the worker with a
private, read-only view of the import path instead of the whole
site-packages. Add an optional seccomp filter or network namespace (where
unprivileged user namespaces exist) to cover UDP and UNIX sockets. Add a
streaming or depth-bounded reply parser to cap parent memory. Consider an
optional dependency-pinning mode that fingerprints declared dependencies.
Keep the same protocol and trust file, so these slot in behind
`isolation.exchange` and `sandbox.apply_landlock`.

## 11. Install and verify

```bash
sha256sum -c XX-AGI-Stage-0.3-Plugin-Isolation.zip.sha256
unzip XX-AGI-Stage-0.3-Plugin-Isolation.zip
cd XX-AGI-Stage-0.3-Plugin-Isolation
python3 -m venv .venv && .venv/bin/pip install .
.venv/bin/xx --version                       # xx 0.3.0
scripts/release_check.sh python3             # compile, 3 runs, modules, smoke tests
python3 - <<'PY'
import sys; sys.path.insert(0, "src")
from xxagi.sandbox import landlock_abi
print("Landlock ABI", landlock_abi(), "(>= 4 needed for required enforcement)")
PY
```
