"""F-1 reproduction and remediation measurement (evidence for
docs/SECURITY_F1_THREAD_AWARE_METER_REPORT.md). Measurement only.

Runs one real sandboxed plugin worker through the CLI test harness with a
mode from tests/test_f1_thread_meter.py (THREADS): COUNT files of MIB MiB
are kept allocated with no name left, by threads, in the *-exitmain modes
after the main thread has exited. The worker gets a 12 s timeout. Prints
the exit code, how long the worker lived and the CLI's error: "write limit
exceeded" means the meter caught it; "timeout" means it went unseen.

Usage (from the repository root, as root and as an unprivileged user):
    python3 scripts/f1_reproduce.py MODE COUNT MIB
MODE: exitmain-fd exitmain-map multi multi-exitmain separate
      separate-exitmain writer-exitmain shutdown.
Everything is freed when the worker exits.
"""
import json, os, sys, unittest
sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "tests"))
sys.argv, ARGS = sys.argv[:1], sys.argv[1:]
import test_f1_thread_meter as T


class Run(T.F1LivePluginTest):
    def runTest(self):
        mode, count, mib = ARGS[0], int(ARGS[1]), int(ARGS[2])
        code, out, err, elapsed = self.run_mode(mode, count, mib, seconds=30, timeout=12)
        print(json.dumps({"mode": mode, "euid": os.geteuid(), "attempted_mib": count * mib,
                          "exit": code, "worker_seconds": round(elapsed, 2),
                          "cli_error": (err.strip().splitlines() or [""])[0][:160]}))


r = unittest.TextTestRunner(verbosity=0, stream=sys.stderr).run(Run())
sys.exit(0 if r.wasSuccessful() else 1)
