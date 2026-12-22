"""F5 reproduction and remediation measurement (evidence for
docs/STAGE_0_3_2_F5_REMEDIATION_REPORT.md). Measurement only.

Runs one real sandboxed plugin worker through the CLI test harness with a
holder from tests/test_f5_remediation.py (HOLD): it keeps COUNT files of
MIB MiB allocated, deletes their names, and waits SECONDS. Prints the exit
code, how long the worker lived, the CLI's error, and the free space the
file system lost while the worker held the files with no name left
(measured inside the worker: before writing, and while holding).

Usage (from the repository root, as root and as an unprivileged user):
    python3 scripts/f5_reproduce.py MODE COUNT MIB SECONDS
MODE: shared4k private4k multi mremap churn fdkeep scm landlock fallocate tiny.
Everything is freed when the worker exits.
"""
import json, os, sys, unittest
sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "tests"))
sys.argv, ARGS = sys.argv[:1], sys.argv[1:]
import test_f5_remediation as T


class Run(T.F5LivePluginTest):
    def runTest(self):
        mode, count, mib, seconds = ARGS[0], int(ARGS[1]), int(ARGS[2]), float(ARGS[3])
        code, out, err, elapsed = self.run_mode(mode, count=count, mib=mib, seconds=seconds)
        try:
            got = json.loads(out)
        except ValueError:
            got = {}
        print(json.dumps({"mode": mode, "euid": os.geteuid(), "count": count, "mib": mib,
                          "exit": code, "worker_seconds": round(elapsed, 2),
                          "retained_mib": got.get("retained_mib"), "plugin": got,
                          "cli_error": (err.strip().splitlines() or [""])[0][:200]}))


r = unittest.TextTestRunner(verbosity=0, stream=open(os.devnull, "w")).run(Run())
sys.exit(0 if r.wasSuccessful() else 1)
