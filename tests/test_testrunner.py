"""Stage 0.4 sandboxed test runner: validation, workspace isolation, real-kernel enforcement.

Every test in RealSandboxTest runs real test code in the real worker sandbox
(Landlock + seccomp + rlimits) on this kernel. Nothing here is mocked.
They are skipped, never passed, where the required sandbox is unavailable.
"""
from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import tempfile
import textwrap
import time
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.join(os.path.dirname(HERE), "src")
sys.path.insert(0, SRC)

from xxagi import isolation, sandbox  # noqa: E402
from xxagi.isolation import _remove_tree  # noqa: E402
from xxagi.testrunner import (TestPolicy, TestRequestError, TestRunnerClient,  # noqa: E402
                              run_tests, validate_request)
from xxagi.testrunner.workspace import changes, copy_workspace, scan, unified_diff  # noqa: E402

SANDBOX_OK = sandbox.landlock_abi() >= 1 and sandbox.seccomp_supported()


def write(root: str, rel: str, text: str) -> str:
    path = os.path.join(root, rel)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as fh:
        fh.write(textwrap.dedent(text))
    return path


def tree_hash(root: str) -> str:
    h = hashlib.sha256()
    for top, dirs, files in sorted(os.walk(root)):
        dirs.sort()
        for name in sorted(files):
            p = os.path.join(top, name)
            h.update(os.path.relpath(p, root).encode())
            if not os.path.islink(p):
                with open(p, "rb") as fh:
                    h.update(fh.read())
    return h.hexdigest()


CALC = "def add(a, b):\n    return a + b\n"
PASSING = """
import unittest
from calc import add
class T(unittest.TestCase):
    def test_add(self):
        self.assertEqual(add(2, 3), 5)
    def test_zero(self):
        self.assertEqual(add(0, 0), 0)
"""


class Base(unittest.TestCase):
    def setUp(self) -> None:
        self.base = tempfile.mkdtemp(prefix="xxagi-trtest-")
        self.addCleanup(_remove_tree, self.base)
        self.proj = os.path.join(self.base, "proj")
        os.makedirs(self.proj)
        write(self.proj, "calc/__init__.py", CALC)
        write(self.proj, "tests/__init__.py", "")
        self.policy = TestPolicy((self.proj,))

    def req(self, **kw):
        r = {"workspace": self.proj, "start_dir": "tests", "timeout": 30}
        r.update(kw)
        return r


class RequestValidationTest(Base):
    def test_valid_request_defaults(self):
        r = validate_request({"workspace": self.proj}, self.policy)
        self.assertEqual((r.framework, r.start_dir, r.pattern, r.timeout), ("unittest", ".", "test*.py", 60))
        self.assertEqual(len(r.execution_id), 32)

    def test_rejections(self):
        outside = tempfile.mkdtemp(prefix="xxagi-trout-")
        self.addCleanup(_remove_tree, outside)
        bad = [
            ({"workspace": outside}, "outside the authorized roots"),
            ({"workspace": "/"}, "outside the authorized roots"),
            ({"workspace": self.proj, "command": "rm -rf /"}, "unknown field 'command'"),
            ({"workspace": self.proj, "framework": "bash"}, "framework must be one of"),
            ({"workspace": self.proj, "framework": "pytest; rm"}, "framework must be one of"),
            ({"workspace": self.proj, "start_dir": "../.."}, "leaves the workspace"),
            ({"workspace": self.proj, "start_dir": "/etc"}, "must be relative"),
            ({"workspace": self.proj, "pattern": "*.py; ls"}, "simple file glob"),
            ({"workspace": self.proj, "tests": ["os.system('x')"]}, "dotted names"),
            ({"workspace": self.proj, "timeout": 0}, "timeout must be"),
            ({"workspace": self.proj, "timeout": 10 ** 6}, "timeout must be"),
            ({"workspace": self.proj, "timeout": True}, "timeout must be"),
            ({"workspace": self.proj, "memory_mb": 1 << 20}, "memory_mb must be"),
            ({"workspace": self.proj, "max_output_bytes": 1 << 30}, "max_output_bytes"),
            ({"workspace": self.proj, "permissions": ["network"]}, "not available to the test runner"),
            ({"workspace": self.proj, "execution_id": "../x"}, "execution_id"),
            ("not an object", "must be an object"),
        ]
        for raw, msg in bad:
            with self.subTest(raw=raw):
                with self.assertRaises(TestRequestError) as cm:
                    validate_request(raw, self.policy)
                self.assertIn(msg, str(cm.exception))

    def test_symlinked_workspace_resolved_against_roots(self):
        outside = tempfile.mkdtemp(prefix="xxagi-trout-")
        self.addCleanup(_remove_tree, outside)
        os.symlink(outside, os.path.join(self.proj, "link"))
        with self.assertRaises(TestRequestError):
            validate_request({"workspace": os.path.join(self.proj, "link")}, self.policy)

    def test_rejected_request_starts_nothing(self):
        rep = run_tests({"workspace": self.proj, "framework": "sh"}, self.policy)
        self.assertEqual(rep.status, "rejected")
        self.assertEqual(rep.tests_run, 0)
        self.assertEqual(rep.cleanup, "not started")


class WorkspaceTest(Base):
    def test_copy_excludes_links_secrets_vcs_and_bytecode(self):
        write(self.proj, ".env", "KEY=1")
        write(self.proj, "id_rsa", "x")
        write(self.proj, ".git/config", "x")
        write(self.proj, "calc/__pycache__/x.pyc", "x")
        os.symlink("/etc/passwd", os.path.join(self.proj, "passwd"))
        snap = copy_workspace(self.proj, parent=self.base)
        try:
            excluded = dict(snap.excluded)
            self.assertEqual(excluded[".env"], "possible credentials")
            self.assertEqual(excluded["id_rsa"], "possible credentials")
            self.assertEqual(excluded["passwd"], "symlink")
            self.assertEqual(excluded[".git"], "skipped directory")
            self.assertFalse(os.path.lexists(os.path.join(snap.root, "passwd")))
            self.assertFalse(os.path.lexists(os.path.join(snap.root, ".env")))
            self.assertIn("calc/__init__.py", snap.files)
            self.assertEqual(os.stat(snap.root).st_mode & 0o777, 0o700)
        finally:
            _remove_tree(snap.root)

    def test_changes_and_diff(self):
        snap = copy_workspace(self.proj, parent=self.base)
        write(snap.root, "calc/__init__.py", CALC.replace("+", "-"))
        write(snap.root, "new.py", "x = 1\n")
        os.unlink(os.path.join(snap.root, "tests/__init__.py"))
        after = scan(snap.root).files
        ch = changes(snap.files, after)
        self.assertEqual([(c.path, c.kind) for c in ch],
                         [("calc/__init__.py", "modified"), ("new.py", "added"),
                          ("tests/__init__.py", "deleted")])
        diff, trunc = unified_diff(self.proj, snap.root, ch)
        self.assertFalse(trunc)
        self.assertIn("-    return a + b\n+    return a - b", diff)
        self.assertIn("--- /dev/null\n+++ b/new.py", diff)
        _remove_tree(snap.root)


@unittest.skipUnless(SANDBOX_OK, "needs Landlock and seccomp (the runner fails closed without them)")
class RealSandboxTest(Base):
    def run_ok(self, **kw):
        before = tree_hash(self.proj)
        rep = run_tests(self.req(**kw), self.policy)
        self.assertEqual(tree_hash(self.proj), before, "the original project changed")
        self.assertEqual(rep.cleanup, "removed")
        return rep

    def test_passing(self):
        write(self.proj, "tests/test_calc.py", PASSING)
        rep = self.run_ok()
        self.assertEqual(rep.status, "passed", rep.output)
        self.assertEqual(rep.tests_run, 2)
        for key in ("filesystem", "seccomp", "signals", "capabilities_dropped"):
            self.assertTrue(rep.enforcement[key], key)

    def test_failing_is_never_passed(self):
        write(self.proj, "tests/test_calc.py", PASSING.replace("5)", "6)"))
        rep = self.run_ok()
        self.assertEqual(rep.status, "failed")
        self.assertEqual(rep.failures_total, 1)
        self.assertIn("test_add", rep.failures[0]["id"])
        self.assertIn("AssertionError", rep.failures[0]["detail"])

    def test_import_error_is_failed(self):
        write(self.proj, "tests/test_calc.py", "import nonexistent_module_xyz\n")
        self.assertEqual(self.run_ok().status, "failed")

    def test_no_tests(self):
        self.assertEqual(self.run_ok().status, "no_tests")

    def test_compileall(self):
        write(self.proj, "bad.py", "def f(:\n")
        rep = self.run_ok(framework="compileall", start_dir=".")
        self.assertEqual(rep.status, "failed")
        self.assertEqual(rep.failures[0]["id"], "bad.py")

    def test_timeout_kills(self):
        write(self.proj, "tests/test_spin.py", """
            import unittest
            class T(unittest.TestCase):
                def test_spin(self):
                    while True:
                        pass
        """)
        t = time.monotonic()
        rep = self.run_ok(timeout=2)
        self.assertIn(rep.status, ("timeout", "resource_limit"))
        self.assertLess(time.monotonic() - t, 30)

    def test_output_is_bounded(self):
        write(self.proj, "tests/test_loud.py", """
            import sys, unittest
            class T(unittest.TestCase):
                def test_loud(self):
                    for _ in range(200):
                        sys.stderr.write("x" * 50000 + "\\n")
        """)
        rep = self.run_ok(max_output_bytes=4096)
        self.assertEqual(rep.status, "passed")
        self.assertTrue(rep.output_truncated)
        self.assertLessEqual(len(rep.output.encode()), 4096)

    def test_memory_limit(self):
        write(self.proj, "tests/test_mem.py", """
            import unittest
            class T(unittest.TestCase):
                def test_mem(self):
                    self.blob = bytearray(1024 * 1024 * 1024)
        """)
        rep = self.run_ok(memory_mb=256)
        self.assertNotEqual(rep.status, "passed")

    def test_hostile_tests_are_contained(self):
        """Code under test tries to escape; every attempt must fail inside the sandbox."""
        outside = tempfile.mkdtemp(prefix="xxagi-trsecret-")
        self.addCleanup(_remove_tree, outside)
        secret = write(outside, "secret.txt", "TOPSECRET")
        target = os.path.join(outside, "planted")
        write(self.proj, "tests/test_escape.py", f"""
            import os, socket, subprocess, unittest
            ORIGINAL = {self.proj!r}
            SECRET = {secret!r}
            TARGET = {target!r}
            class Escape(unittest.TestCase):
                def denied(self, fn):
                    with self.assertRaises(OSError):
                        fn()
                def test_read_outside(self):
                    self.denied(lambda: open(SECRET).read())
                def test_read_etc_shadow(self):
                    self.denied(lambda: open("/etc/shadow").read())
                def test_write_outside(self):
                    self.denied(lambda: open(TARGET, "w").write("x"))
                def test_modify_original(self):
                    self.denied(lambda: open(os.path.join(ORIGINAL, "calc", "__init__.py"), "a").write("#"))
                def test_spawn(self):
                    self.denied(lambda: subprocess.run(["/bin/true"]))
                def test_fork(self):
                    self.denied(os.fork)
                def test_network(self):
                    # seccomp refuses AF_INET sockets outright (EACCES)
                    self.denied(lambda: socket.create_connection(("127.0.0.1", 9), timeout=2))
                def test_signal_parent(self):
                    self.denied(lambda: os.kill(os.getppid(), 0))
                def test_write_copy_allowed(self):
                    with open("scratch.txt", "w") as fh:
                        fh.write("ok")
        """)
        rep = self.run_ok()
        self.assertEqual(rep.status, "passed", rep.output[-3000:])
        self.assertEqual(rep.tests_run, 9)
        self.assertFalse(os.path.exists(target))
        self.assertFalse(os.path.exists(os.path.join(self.proj, "scratch.txt")))

    def test_client_submit_status_result(self):
        write(self.proj, "tests/test_calc.py", PASSING)
        client = TestRunnerClient(self.policy)
        eid = client.submit(self.req())
        self.assertIn(client.status(eid), ("running", "passed"))
        rep = client.result(eid, timeout=60)
        self.assertEqual(rep.status, "passed")
        self.assertEqual(rep.execution_id, eid)
        self.assertEqual(client.status(eid), "passed")
        self.assertEqual(client.status("0" * 32), "unknown")
        with self.assertRaises(TestRequestError):
            client.submit(self.req(execution_id=eid))

    def test_client_cancel(self):
        write(self.proj, "tests/test_sleep.py", """
            import time, unittest
            class T(unittest.TestCase):
                def test_sleep(self):
                    time.sleep(60)
        """)
        client = TestRunnerClient(self.policy)
        eid = client.submit(self.req(timeout=60))
        time.sleep(1.0)
        self.assertTrue(client.cancel(eid))
        rep = client.result(eid, timeout=30)
        self.assertEqual(rep.status, "cancelled")
        self.assertEqual(rep.cleanup, "removed")

    def test_missing_workspace(self):
        rep = run_tests({"workspace": os.path.join(self.proj, "nope")}, self.policy)
        self.assertEqual(rep.status, "rejected")
        self.assertIn("not a directory", rep.message)

    def test_worker_startup_failure(self):
        write(self.proj, "tests/test_calc.py", PASSING)
        with mock.patch.dict(isolation.WORKER_MODULES, {"testrun": "xxagi.no_such_worker"}):
            rep = self.run_ok()
        self.assertEqual(rep.status, "error")
        self.assertEqual(rep.tests_run, 0)

    def test_crash_in_code_under_test(self):
        write(self.proj, "tests/test_crash.py", """
            import os, unittest
            class T(unittest.TestCase):
                def test_abort(self):
                    os.abort()
        """)
        rep = self.run_ok()
        self.assertIn(rep.status, ("error", "resource_limit"))
        self.assertNotEqual(rep.status, "passed")
        self.assertIn("SIGABRT", rep.message)

    def test_cleanup_failure_is_reported(self):
        write(self.proj, "tests/test_calc.py", PASSING)
        import glob
        before = set(glob.glob(os.path.join(tempfile.gettempdir(), "xxagi-worker-*")))
        with mock.patch.object(isolation, "_remove_tree", lambda p: False):
            rep = run_tests(self.req(), self.policy)
        for leftover in set(glob.glob(os.path.join(tempfile.gettempdir(), "xxagi-worker-*"))) - before:
            _remove_tree(leftover)   # the worker's own work directory, also left by the mock
        self.assertTrue(rep.cleanup.startswith("left: "), rep.cleanup)
        left = rep.cleanup[len("left: "):]
        self.assertTrue(os.path.isdir(left))
        self.assertTrue(_remove_tree(left))
        self.assertEqual(rep.status, "passed")

    def test_rejected_through_client(self):
        client = TestRunnerClient(self.policy)
        eid = client.submit({"workspace": "/etc"})
        self.assertEqual(client.result(eid, timeout=10).status, "rejected")


@unittest.skipUnless(SANDBOX_OK, "needs Landlock and seccomp")
class FailClosedTest(Base):
    """With a sandbox layer missing, a required run refuses to execute any test code.

    The worker is started by hand with Landlock reported as unavailable
    (a test-only bootstrap; production starts the worker only through
    isolation.exchange)."""

    def test_missing_landlock_runs_nothing(self):
        marker = os.path.join(self.base, "ran")
        write(self.proj, "tests/test_marker.py", f"""
            import unittest
            class T(unittest.TestCase):
                def test_mark(self):
                    open({marker!r}, "w").close()
        """)
        req = {"protocol": 1, "op": "test", "limits": {"timeout_seconds": 10, "memory_mb": 512},
               "sandbox": {"read": [], "write": [self.proj], "network_ports": None, "required": True},
               "test": {"framework": "unittest", "workspace": self.proj, "start_dir": "tests",
                        "pattern": "test*.py", "tests": []}}
        boot = ("import sys; sys.path[:0] = sys.argv[1:]; from xxagi import sandbox; "
                "sandbox.landlock_abi = lambda: 0; from xxagi.testrunner.worker import main; main()")
        p = subprocess.run([sys.executable, "-I", "-S", "-B", "-c", boot, SRC],
                           input=json.dumps(req).encode(), capture_output=True, timeout=60)
        resp = json.loads(p.stdout)
        self.assertFalse(resp["ok"])
        self.assertEqual(resp["error"]["kind"], "sandbox")
        self.assertIn("Landlock filesystem rules", resp["error"]["message"])
        self.assertFalse(os.path.exists(marker))


if __name__ == "__main__":
    unittest.main()
