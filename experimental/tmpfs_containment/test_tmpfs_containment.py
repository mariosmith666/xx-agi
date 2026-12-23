"""EXPERIMENTAL: tests of the tmpfs containment prototype (real kernel).

Not part of the production suite, the security gate or the release check.
Run from the repository root:

    python3 -m unittest discover -s experimental/tmpfs_containment -v

Run it as root and as an unprivileged user. Tests are skipped, with the
reason, where user namespaces or the production sandbox are unavailable.
See docs/EXPERIMENT_TMPFS_CONTAINMENT_DESIGN.md §7 for the numbering.
"""
from __future__ import annotations

import json
import os
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
sys.path[:0] = [HERE, os.path.join(ROOT, "src"), os.path.join(ROOT, "tests")]

import box  # noqa: E402
from xxagi import isolation, sandbox  # noqa: E402

PAYLOAD = os.path.join(HERE, "payload.py")
MIB = 1 << 20
SIZE = 256 * MIB
AVAILABLE, REASON = box.probe()
needs_userns = unittest.skipUnless(AVAILABLE, f"containment unavailable: {REASON}")
SECCOMP = sandbox.seccomp_supported()


def shmem_mib() -> int:
    with open("/proc/meminfo") as fh:
        for line in fh:
            if line.startswith("Shmem:"):
                return int(line.split()[1]) >> 10
    raise RuntimeError("no Shmem in /proc/meminfo")


class Base(unittest.TestCase):
    def setUp(self):
        self.mp = tempfile.mkdtemp(prefix="xxagi-tmpfs-test-")
        self.addCleanup(self._rmdir)

    def _rmdir(self):
        self.assertEqual(os.listdir(self.mp), [], "something reached the host directory")
        os.rmdir(self.mp)

    def contained(self, *args, size=SIZE, inodes=1000, preexec=None):
        cmd = box.wrap([sys.executable, "-I", PAYLOAD, self.mp, *args], self.mp, size, inodes)
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=120, preexec_fn=preexec)
        return p


@needs_userns
class EnforcementTest(Base):
    def payload(self, *args, **kw):
        p = self.contained(*args, **kw)
        self.assertEqual(p.returncode, 0, p.stderr)
        return json.loads(p.stdout)

    def test_1_probe(self):
        self.assertTrue(AVAILABLE, REASON)

    def test_2_write_limit(self):
        got = self.payload("write", "400")
        self.assertEqual(got["written_mib"], 256)
        self.assertEqual(got["errors"], ["No space left on device"])

    def test_2_inode_limit(self):
        got = self.payload("inodes", inodes=100)
        self.assertEqual(got["error"], "No space left on device")
        self.assertEqual(got["files"], 99)   # the root directory takes one inode

    def test_3_deleted_file_holders_bounded(self):
        got = self.payload("holders")
        self.assertTrue(got["landlock_domain_holds"], got)   # every holder really held
        self.assertEqual(got["retained_mib"], 250)            # 5 x 50 MiB, all names gone
        self.assertGreaterEqual(got["used_mib"], 250)         # still charged to the tmpfs
        self.assertLessEqual(got["more_written_mib"], 6)      # only what is left of 256 MiB
        self.assertIn("No space left on device", got["errors"])

    def test_4_fallocate_keep_size_bounded(self):
        self.assertEqual(self.payload("fallocate")["fallocate"], "No space left on device")

    def test_5_known_gap_memfd_not_bounded(self):
        # memfd lives on the kernel's internal shmem mount: not limited here.
        # If this starts failing, the gap closed and the design doc must change.
        self.assertEqual(self.payload("memfd", "300")["memfd_mib"], 300)

    def test_9_no_capabilities_inside(self):
        got = self.payload("escape")
        self.assertEqual(got["CapEff"], "0000000000000000")
        self.assertNotEqual(got["uid"], 0)
        for key in ("umount", "remount", "mount"):
            self.assertEqual(got[key], "Operation not permitted", key)

    def test_10_nested_namespace_weakness_without_seccomp(self):
        # Demonstrates the documented weakness: contained code that may
        # call unshare can mount an unbounded tmpfs over the mountpoint.
        got = self.payload("nested")
        self.assertEqual(got["unshare"], "ok")
        self.assertEqual(got["mount_over"], "ok")

    @unittest.skipUnless(SECCOMP, "needs the production seccomp filter (x86_64)")
    def test_10_nested_namespace_denied_by_production_seccomp(self):
        code = ("import ctypes,sys; sys.path.insert(0, %r); from xxagi import sandbox; "
                "ctypes.CDLL(None).prctl(38,1,0,0,0); sandbox.apply_seccomp(False); "
                "import runpy; sys.argv=[%r, %r, 'nested']; runpy.run_path(%r, run_name='__main__')"
                % (os.path.join(ROOT, "src"), PAYLOAD, self.mp, PAYLOAD))
        cmd = box.wrap([sys.executable, "-I", "-c", code], self.mp, SIZE, 1000)
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(json.loads(p.stdout)["unshare"], "Permission denied")


@needs_userns
class IsolationAndCleanupTest(Base):
    def test_6_7_8_host_view_usage_and_cleanup(self):
        before = shmem_mib()
        cmd = box.wrap([sys.executable, "-I", PAYLOAD, self.mp, "hold", "200", "60"], self.mp, SIZE, 1000)
        p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        try:
            held = json.loads(p.stdout.readline())
            self.assertEqual(held["held_mib"], 200)
            # 6: the host sees neither the files nor the mount.
            self.assertEqual(os.listdir(self.mp), [])
            with open("/proc/self/mountinfo") as fh:
                self.assertNotIn(self.mp, fh.read())
            # 7: the parent measures exactly through the worker's own root.
            use = box.usage(p.pid, self.mp)
            self.assertEqual(use["used_bytes"] >> 20, 200)
            self.assertEqual(use["size_bytes"], SIZE)
            self.assertGreater(shmem_mib() - before, 150)
        finally:
            p.send_signal(signal.SIGKILL)
            p.wait()
            p.stdout.close()
            p.stderr.close()
        # 8: the kernel freed the tmpfs with the namespace.
        for _ in range(20):
            if shmem_mib() - before < 50:
                break
            time.sleep(0.1)
        self.assertLess(shmem_mib() - before, 50)
        self.assertEqual(os.listdir(self.mp), [])


class LauncherFailsClosedTest(Base):
    def test_11_unshare_denied_by_production_seccomp(self):
        if not SECCOMP:
            self.skipTest("needs the production seccomp filter (x86_64)")

        def pre():
            import ctypes
            ctypes.CDLL(None).prctl(38, 1, 0, 0, 0)
            sandbox.apply_seccomp(False)
        cmd = box.wrap(["/bin/echo", "PAYLOAD RAN"], self.mp, SIZE, 100)
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=60, preexec_fn=pre)
        self.assertEqual(p.returncode, box.FAIL)
        self.assertEqual(p.stdout, "")
        self.assertIn("unshare: Permission denied", p.stderr)

    def test_12_argument_validation(self):
        other = tempfile.mkdtemp(prefix="xxagi-tmpfs-test-")
        self.addCleanup(os.rmdir, other)
        full = tempfile.mkdtemp(prefix="xxagi-tmpfs-test-")
        open(os.path.join(full, "x"), "w").close()
        self.addCleanup(lambda: (os.unlink(os.path.join(full, "x")), os.rmdir(full)))
        link = other + "-link"
        os.symlink(other, link)
        self.addCleanup(os.unlink, link)
        cases = {
            "relative": (["rel/dir", str(SIZE), "100"], "absolute path"),
            "symlink": ([link, str(SIZE), "100"], "without symlinks"),
            "not empty": ([full, str(SIZE), "100"], "not empty"),
            "missing": ([other + "-missing", str(SIZE), "100"], "No such file"),
            "too small": ([other, "1024", "100"], "size must be"),
            "too large": ([other, str(8 << 30), "100"], "size must be"),
            "inodes": ([other, str(SIZE), "1"], "inodes must be"),
            "not a number": ([other, "lots", "100"], "integers"),
        }
        if os.geteuid() == 0:   # a directory owned by someone else
            foreign = tempfile.mkdtemp(prefix="xxagi-tmpfs-test-")
            os.chown(foreign, 65534, 65534)
            self.addCleanup(os.rmdir, foreign)
            cases["foreign owner"] = ([foreign, str(SIZE), "100"], "not owned by the caller")
        for name, (args, message) in cases.items():
            with self.subTest(name):
                p = subprocess.run([sys.executable, "-I", "-S", "-B", box.LAUNCHER, *args, "--",
                                    "/bin/echo", "PAYLOAD RAN"], capture_output=True, text=True)
                self.assertEqual(p.returncode, box.FAIL, p.stderr)
                self.assertEqual(p.stdout, "")
                self.assertIn(message, p.stderr)


try:
    from helpers import HAS_SANDBOX
    from test_sandbox_remediation import RemediationTest
except Exception:   # pragma: no cover - the production test helpers are missing
    HAS_SANDBOX, RemediationTest = False, unittest.TestCase

HOSTILE = r'''
import json, os

class Plugin(Agent):
    name = "probe"
    description = "tmpfs containment probe"
    def run(self, task, ctx):
        written, error, i = 0, None, 0
        try:   # 60 MiB files: RLIMIT_FSIZE (64 MiB) is per file
            while written < int(task):
                with open(os.path.join(ctx.temp_dir, "f%d" % i), "wb") as fh:
                    for _ in range(60):
                        fh.write(b"x" * (1 << 20))
                        fh.flush()
                        written += 1
                i += 1
        except OSError as exc:
            error = exc.strerror
        st = os.statvfs(ctx.temp_dir)
        return Result(json.dumps({"written_mib": written, "error": error,
                                  "fs_size_mib": (st.f_blocks * st.f_frsize) >> 20}))
'''


@unittest.skipUnless(AVAILABLE and HAS_SANDBOX, "needs containment and the production sandbox")
class CompositionTest(RemediationTest):
    """13: the real plugin worker inside containment, wrapped by this test only."""

    def test_13_kernel_limit_inside_the_real_sandbox(self):
        real = subprocess.Popen

        def popen(cmd, *a, **kw):
            if "-c" in cmd and any("xxagi.worker" in str(x) for x in cmd):
                cmd = box.wrap(cmd, kw["env"]["TMPDIR"], SIZE, 10000)
            return real(cmd, *a, **kw)
        caps = ("temp_storage",)
        self.make(caps=caps, source=HOSTILE)
        self.approve(caps=caps, timeout=60)
        with mock.patch.object(isolation.subprocess, "Popen", popen):
            code, out, err = self.run_probe("400")
        self.assertEqual(code, 0, err)
        got = json.loads(out)
        self.assertEqual(got["fs_size_mib"], 256)          # the plugin's temp_dir is our tmpfs
        self.assertEqual(got["error"], "No space left on device")
        self.assertLessEqual(got["written_mib"], 256)
        # The unchanged sampled meter watched the host directory, which stayed
        # empty, so it never fired: today's meter is blind to contained
        # storage and would need box.usage() (design §3.2). Not integrated.
        self.assertNotIn("write limit", err)


THREAD_EXIT = r"""
import ctypes, mmap, os, threading, time

class Plugin(Agent):
    name = "probe"
    description = "review finding F-1 under containment"
    def run(self, task, ctx):
        def holder():
            keep, held, error = [], 0, None
            try:
                for i in range(8):
                    p = os.path.join(ctx.temp_dir, "h%d" % i)
                    fd = os.open(p, os.O_CREAT | os.O_RDWR, 0o600)
                    for _ in range(60):
                        os.write(fd, b"x" * (1 << 20))
                        held += 1
                    keep.append(mmap.mmap(fd, 4096, mmap.MAP_PRIVATE, mmap.PROT_READ))
                    os.close(fd)
                    os.unlink(p)
            except OSError as exc:
                error = exc.strerror
            os.write(2, ("HELD_MIB=%d ERROR=%s\n" % (held, error)).encode())
            time.sleep(30)
        threading.Thread(target=holder).start()
        time.sleep(0.3)
        ctypes.CDLL(None).syscall(60, 0)   # SYS_exit: only the main thread ends
"""


@unittest.skipUnless(AVAILABLE and HAS_SANDBOX, "needs containment and the production sandbox")
class ReviewF1Test(RemediationTest):
    """14: review finding F-1 (main thread exits, another thread holds deleted
    files; the meter, reading /proc/<pid>/maps and fd, sees nothing). On d1bf01e
    the meter alone lets 480 MiB be held until the timeout. Under containment
    the kernel stops it at the tmpfs size."""

    def test_14_thread_exit_bounded_by_tmpfs(self):
        real = subprocess.Popen

        def popen(cmd, *a, **kw):
            if "-c" in cmd and any("xxagi.worker" in str(x) for x in cmd):
                cmd = box.wrap(cmd, kw["env"]["TMPDIR"], SIZE, 10000)
            return real(cmd, *a, **kw)
        caps = ("temp_storage",)
        self.make(caps=caps, source=THREAD_EXIT)
        self.approve(caps=caps, timeout=5)
        with mock.patch.object(isolation.subprocess, "Popen", popen):
            code, out, err = self.cli("--debug", "run", "probe", "x", "--root", self.root)
        self.assertNotEqual(code, 0)
        self.assertIn("timeout", err)              # the meter still sees nothing (F-1)
        line = [l for l in err.splitlines() if "HELD_MIB=" in l]
        self.assertEqual(len(line), 1, err)
        held = int(line[0].split("HELD_MIB=")[1].split()[0])
        self.assertLessEqual(held, 256)            # but the kernel stopped it
        self.assertIn("No space left on device", line[0])


if __name__ == "__main__":
    unittest.main()
