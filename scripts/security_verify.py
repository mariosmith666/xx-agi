#!/usr/bin/env python3
"""Security verification gate for CI: Stage 0.3.2 sandbox enforcement.

Standard library only. Two commands:

  security_verify.py prereqs --context {unprivileged,root}
      Checks the platform before any test runs and fails, with the reason,
      if enforcement can't be exercised: Linux x86_64, CPython >= 3.9,
      Landlock ABI >= 4, seccomp filter support,
      PR_SET_NO_NEW_PRIVS, and the expected privilege context.

  security_verify.py run --context {unprivileged,root} [--json FILE]
      Runs the modules in MODULES (sandbox closure, remediation, hardening,
      plugin security, test runner, F5 and F-1 remediation) verbosely,
      prints every test result, then fails unless exactly EXPECTED_TESTS
      tests ran with 0 failures, 0 errors, 0 skips and 0 unexpected
      successes. A skipped enforcement test is never counted as a pass.

Nothing here changes what the tests check: the modules are loaded and run
exactly as `python -m unittest` would run them.
"""
from __future__ import annotations

import argparse
import ctypes
import json
import os
import platform
import sys
import time
import unittest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
SRC = os.path.join(ROOT, "src")
TESTS = os.path.join(ROOT, "tests")
MODULES = ("test_sandbox_closure", "test_sandbox_remediation", "test_sandbox_hardening", "test_plugin_security",
           "test_testrunner", "test_f5_remediation", "test_f1_thread_meter")
# 22 + 31 + 32 + 60 at the 0.3.2 closure (145), + 23 test-runner tests in Stage 0.4,
# + 29 F5 remediation tests (197), + 28 F-1 thread-aware meter tests (225);
# a change must be deliberate
EXPECTED_TESTS = 225
MIN_ABI = 4                  # filesystem + TCP-port rules: required enforcement; since 0.3.2
                             # no test needs more (signals are also restricted by seccomp)
CAP_SYS_RESOURCE = 24
PR_GET_NO_NEW_PRIVS = 39


def _annotate(level, msg):
    """GitHub workflow command (shown on the run page and in the API)."""
    if os.environ.get("GITHUB_ACTIONS") == "true":
        print(f"::{level} title=security-verify::{msg.replace(chr(10), ' ')}", flush=True)


def _summary(text):
    path = os.environ.get("GITHUB_STEP_SUMMARY")
    if path:
        with open(path, "a", encoding="utf-8") as fh:
            fh.write(text + "\n")


def _status_field(name):
    with open("/proc/self/status") as fh:
        for line in fh:
            if line.startswith(name + ":"):
                return line.split(":", 1)[1].strip()
    return None


def _import_sandbox():
    # Same module path as `cd tests && python -m unittest`: drop this script's
    # own directory (sys.path[0]), which would otherwise reach the plugin
    # import path the tests hand to workers.
    here = os.path.realpath(os.path.dirname(os.path.abspath(__file__)))
    sys.path[:] = [p for p in sys.path if os.path.realpath(p or ".") != here]
    sys.path[:0] = [SRC, TESTS]
    from xxagi import __version__, sandbox
    return __version__, sandbox


def prereqs(context):
    problems, facts = [], {}
    facts["kernel"] = platform.release()
    facts["system"] = platform.system()
    facts["machine"] = platform.machine()
    facts["python"] = f"{platform.python_implementation()} {platform.python_version()} ({sys.executable})"
    if facts["system"] != "Linux":
        problems.append(f"system is {facts['system']}, not Linux")
    if facts["machine"] != "x86_64":
        problems.append(f"architecture is {facts['machine']}, not x86_64 (the seccomp filter is x86_64-only)")
    if sys.version_info < (3, 9) or platform.python_implementation() != "CPython":
        problems.append("needs CPython >= 3.9")
    version, sandbox = _import_sandbox()
    facts["xxagi"] = version
    abi = sandbox.landlock_abi()
    facts["landlock_abi"] = abi
    try:
        with open("/sys/kernel/security/lsm") as fh:
            facts["lsm"] = fh.read().strip()
    except OSError as exc:
        facts["lsm"] = f"unreadable ({exc.strerror})"
    if abi < MIN_ABI:
        problems.append(f"Landlock ABI {abi} < {MIN_ABI}: kernel lacks Landlock filesystem + TCP rules "
                        f"(0 = Landlock not built or not enabled in the LSM list)")
    facts["seccomp_supported"] = sandbox.seccomp_supported()
    facts["proc_seccomp_mode"] = _status_field("Seccomp")
    if not facts["seccomp_supported"]:
        problems.append("seccomp filter not supported (needs Linux x86_64 with CONFIG_SECCOMP_FILTER)")
    libc = ctypes.CDLL(None, use_errno=True)
    nnp = libc.prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0)
    facts["no_new_privs_query"] = nnp
    if nnp < 0:
        problems.append("prctl(PR_GET_NO_NEW_PRIVS) unsupported")
    euid = os.geteuid()
    cap_eff = int(_status_field("CapEff") or "0", 16)
    facts["euid"] = euid
    facts["CapEff"] = f"{cap_eff:016x}"
    facts["has_CAP_SYS_RESOURCE"] = bool(cap_eff >> CAP_SYS_RESOURCE & 1)
    if context == "unprivileged":
        if euid == 0:
            problems.append("unprivileged context requested but euid is 0")
        if cap_eff:
            problems.append(f"unprivileged context requested but CapEff is {cap_eff:#x}")
    else:
        if euid != 0:
            problems.append(f"root context requested but euid is {euid}")
        if not cap_eff:
            problems.append("root context has no effective capabilities: capability drop would not be exercised")
    print(json.dumps({"context": context, **facts}, indent=1), flush=True)
    for k, v in facts.items():
        _annotate("notice", f"[{context}] {k} = {v}")
    _summary(f"### Prerequisites ({context})\n\n| check | value |\n|---|---|\n"
             + "\n".join(f"| {k} | `{v}` |" for k, v in facts.items()))
    if problems:
        for p in problems:
            _annotate("error", f"[{context}] prerequisite failed: {p}")
            print("PREREQUISITE FAILED:", p, flush=True)
        _summary("\n**Prerequisites FAILED:**\n\n" + "\n".join(f"- {p}" for p in problems))
        return 1
    print(f"prerequisites ok ({context})", flush=True)
    _summary(f"\nPrerequisites ok ({context}).")
    return 0


class _Recorder(unittest.TextTestResult):
    def __init__(self, *a, **kw):
        super().__init__(*a, **kw)
        self.passed = []

    def addSuccess(self, test):
        super().addSuccess(test)
        self.passed.append(test.id())


def run(context, json_path):
    json_path = os.path.abspath(json_path) if json_path else None  # before the chdir below
    _import_sandbox()
    os.chdir(TESTS)  # same working directory as `cd tests && python -m unittest`
    suite = unittest.defaultTestLoader.loadTestsFromNames(MODULES)
    discovered = suite.countTestCases()
    print(f"discovered {discovered} tests in {', '.join(MODULES)} (expected {EXPECTED_TESTS})", flush=True)
    runner = unittest.TextTestRunner(stream=sys.stdout, verbosity=2, resultclass=_Recorder)
    start = time.monotonic()
    result = runner.run(suite)
    elapsed = time.monotonic() - start
    counts = {
        "context": context,
        "discovered": discovered,
        "ran": result.testsRun,
        "passed": len(result.passed),
        "failed": len(result.failures),
        "errors": len(result.errors),
        "skipped": len(result.skipped),
        "expected_failures": len(result.expectedFailures),
        "unexpected_successes": len(result.unexpectedSuccesses),
        "seconds": round(elapsed, 1),
        "skipped_tests": [f"{t.id()}: {why}" for t, why in result.skipped],
        "failed_tests": [t.id() for t, _ in result.failures],
        "error_tests": [t.id() for t, _ in result.errors],
    }
    problems = []
    if discovered != EXPECTED_TESTS or result.testsRun != EXPECTED_TESTS:
        problems.append(f"expected {EXPECTED_TESTS} tests, discovered {discovered}, ran {result.testsRun}")
    for key in ("failed", "errors", "skipped", "expected_failures", "unexpected_successes"):
        if counts[key]:
            problems.append(f"{counts[key]} {key.replace('_', ' ')}")
    if counts["passed"] != EXPECTED_TESTS:
        problems.append(f"{counts['passed']} passed, not {EXPECTED_TESTS}")
    counts["verdict"] = "FAIL" if problems else "PASS"
    print("\n=== security verification summary ===", flush=True)
    print(json.dumps(counts, indent=1), flush=True)
    if json_path:
        with open(json_path, "w", encoding="utf-8") as fh:
            json.dump(counts, fh, indent=1)
    line = (f"[{context}] ran {counts['ran']}, passed {counts['passed']}, failed {counts['failed']}, "
            f"errors {counts['errors']}, skipped {counts['skipped']} in {counts['seconds']} s")
    _annotate("notice" if not problems else "error", line)
    for s in counts["skipped_tests"]:
        _annotate("error", f"[{context}] skipped: {s}")
    _summary(f"### Enforcement tests ({context}): **{counts['verdict']}**\n\n"
             "| ran | passed | failed | errors | skipped |\n|---|---|---|---|---|\n"
             f"| {counts['ran']} | {counts['passed']} | {counts['failed']} | {counts['errors']} | {counts['skipped']} |\n"
             + ("".join(f"\n- skipped: `{s}`" for s in counts["skipped_tests"]))
             + ("".join(f"\n- FAILED: {p}" for p in problems)))
    if problems:
        print("SECURITY VERIFICATION FAILED: " + "; ".join(problems), flush=True)
        return 1
    print(f"SECURITY VERIFICATION PASSED: {EXPECTED_TESTS}/{EXPECTED_TESTS} enforcement tests ran and passed, "
          f"0 skipped ({context})", flush=True)
    return 0


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("command", choices=("prereqs", "run"))
    ap.add_argument("--context", choices=("unprivileged", "root"), required=True)
    ap.add_argument("--json", help="write the run summary to this file")
    a = ap.parse_args(argv)
    return prereqs(a.context) if a.command == "prereqs" else run(a.context, a.json)


if __name__ == "__main__":
    sys.exit(main())
