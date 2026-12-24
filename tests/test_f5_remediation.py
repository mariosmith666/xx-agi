"""F5 remediation: deleted files the write limit could not see.

Stage 0.3.2 counted a deleted file held only by a memory mapping as the
mapped length where /proc/<pid>/map_files can't be stat'ed (non-root), and
ignored private mappings everywhere. The F5 assessment measured 600 MiB to
3.6 GiB retained against the 256 MiB limit. The remediation also found three
more holders that neither /proc/<pid>/fd nor /proc/<pid>/maps shows:
descriptors in flight in a socket (SCM_RIGHTS), Landlock rulesets and
domains, and fallocate(FALLOC_FL_KEEP_SIZE), which allocates past
RLIMIT_FSIZE.

Layers:
* F5SeccompPolicyTest: the BPF program evaluated rule by rule (no kernel).
* F5AccountingTest: the meter's arithmetic with /proc replaced by fixtures
  (a simulation: it checks the rules, not the kernel).
* F5LivePluginTest, F5LiveRunnerTest: real workers on this kernel, through
  the CLI and through the sandboxed test runner. Each scenario must be
  caught (worker killed, everything removed) or refused by the sandbox.
  Skipped, never passed, without Landlock and seccomp.
"""
from __future__ import annotations

import errno
import json
import os
import subprocess
import sys
import tempfile
import textwrap
import time
import unittest
from unittest import mock

from helpers import HAS_SANDBOX
from test_sandbox_remediation import ALLOW, DENY, SELF, RemediationTest, bpf_eval

from xxagi import isolation, sandbox
from xxagi.isolation import _remove_tree
from xxagi.testrunner import TestPolicy, run_tests

needs_sandbox = unittest.skipUnless(HAS_SANDBOX, "needs Landlock ABI >= 4 and seccomp on x86_64")
EOPNOTSUPP = 0x00050000 | 95
MIB = 1 << 20
# Written out rather than read from sandbox._NR (see test_sandbox_closure).
NUM = {"sendmsg": 46, "sendmmsg": 307, "fallocate": 285, "landlock_create_ruleset": 444,
       "landlock_add_rule": 445, "landlock_restrict_self": 446}


# ------------------------------------------------------------------ policy
class F5SeccompPolicyTest(unittest.TestCase):
    def programs(self):
        return [sandbox._seccomp_program(tcp, SELF) for tcp in (False, True)]

    def test_numbers_match_the_filter_table(self):
        for name, nr in NUM.items():
            self.assertEqual(sandbox._NR.get(name), nr, name)

    def test_descriptor_passing_denied(self):
        for prog in self.programs():
            for name in ("sendmsg", "sendmmsg"):
                self.assertEqual(bpf_eval(prog, NUM[name], (3, 0, 0)), DENY, name)

    def test_landlock_calls_denied(self):
        for prog in self.programs():
            for name in ("landlock_create_ruleset", "landlock_add_rule", "landlock_restrict_self"):
                self.assertEqual(bpf_eval(prog, NUM[name], (0, 0, 0)), DENY, name)

    def test_fallocate_only_mode_zero(self):
        for prog in self.programs():
            self.assertEqual(bpf_eval(prog, NUM["fallocate"], (3, 0, 0, 1 << 20)), ALLOW)
            # KEEP_SIZE, PUNCH_HOLE|KEEP_SIZE, COLLAPSE, ZERO_RANGE(|KEEP_SIZE),
            # INSERT, UNSHARE, WRITE_ZEROES, and junk in the high word's place.
            for mode in (1, 3, 8, 0x10, 0x11, 0x20, 0x40, 0x80, 0xFFFFFFFF, 1 << 31):
                self.assertEqual(bpf_eval(prog, NUM["fallocate"], (3, mode, 0, 1 << 20)),
                                 EOPNOTSUPP, hex(mode))

    def test_reads_and_ordinary_sends_still_allowed(self):
        # sendto, recvfrom, recvmsg, write, ftruncate, mmap, munmap, mremap
        for prog in self.programs():
            for nr in (44, 45, 47, 1, 77, 9, 11, 25):
                self.assertEqual(bpf_eval(prog, nr, (3, 0, 0)), ALLOW, nr)


# --------------------------------------------------------------- accounting
def maps_line(start, dev, ino, path, perms=b"rw-s"):
    return b"%x-%x %s 00000000 %s %d %s" % (start, start + 0x1000, perms, dev, ino, path)


class F5AccountingTest(unittest.TestCase):
    """The meter's rules with /proc replaced (simulation, not kernel evidence)."""

    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="xxagi-f5acct-")
        self.addCleanup(_remove_tree, self.dir)
        self.meter = isolation._WriteMeter([self.dir])
        self.charge = self.meter.file_charge

    def mappings(self, lines, seen=(), stat=None):
        data = b"\n".join(lines) + b"\n"
        opened = mock.mock_open(read_data=data)
        stat = stat or mock.Mock(side_effect=OSError(errno.EACCES, "denied"))
        with mock.patch("builtins.open", opened), mock.patch.object(isolation.os, "stat", stat):
            return self.meter._deleted_mappings(1, set(seen))

    def test_charge_is_the_file_size_limit_plus_margin(self):
        self.assertEqual(self.charge, sandbox.FILE_SIZE_LIMIT + isolation.UNMEASURED_FILE_MARGIN)

    def test_private_mapping_charged(self):
        for perms in (b"r--p", b"rw-p", b"r-xp"):
            self.assertEqual(self.mappings([maps_line(0x7f00000, b"08:01", 9, b"/t/x (deleted)",
                                                      perms)]), self.charge, perms)

    def test_small_shared_mapping_charged_in_full(self):
        # 0.3.2 charged the 4 KiB mapped length here.
        self.assertEqual(self.mappings([maps_line(0x7f00000, b"08:01", 9, b"/t/x (deleted)")]),
                         self.charge)

    def test_cumulative_and_counted_once_per_file(self):
        lines = [maps_line(0x7f00000 + i * 0x1000, b"08:01", ino, b"/t/f (deleted)", perms)
                 for i, (ino, perms) in enumerate([(1, b"rw-s"), (1, b"r--p"), (1, b"rw-s"),
                                                   (2, b"r--p"), (3, b"rw-s"), (3, b"rw-p")])]
        self.assertEqual(self.mappings(lines), 3 * self.charge)

    def test_same_inode_on_another_device_is_another_file(self):
        lines = [maps_line(0x7f00000, b"08:01", 5, b"/a (deleted)"),
                 maps_line(0x7f01000, b"08:02", 5, b"/b (deleted)")]
        self.assertEqual(self.mappings(lines), 2 * self.charge)

    def test_file_held_by_a_descriptor_not_counted_twice(self):
        lines = [maps_line(0x7f00000, b"08:01", 5, b"/a (deleted)")]
        self.assertEqual(self.mappings(lines, seen={(8, 1, 5)}), 0)

    def test_exclusions(self):
        lines = [maps_line(0x7f00000, b"00:01", 7, b"/dev/zero (deleted)"),   # anonymous shared memory
                 maps_line(0x7f01000, b"08:01", 8, b"/t/named"),
                 maps_line(0x7f02000, b"00:00", 0, b"[heap]", b"rw-p")]
        self.assertEqual(self.mappings(lines), 0)

    def test_lookalike_of_dev_zero_charged(self):
        lines = [maps_line(0x7f00000, b"08:01", 7, b"/tmp/x/dev/zero (deleted)")]
        self.assertEqual(self.mappings(lines), self.charge)

    def test_unparseable_lines_fail_closed(self):
        lines = [b"zz-yy rw-s 00000000 08:01 7 /t/a (deleted)",
                 b"7f00-7f10 rw-s 00000000 xx 7 /t/b (deleted)",
                 b"7f00-7f10 rw-s 00000000 08:01 notanumber /t/c (deleted)",
                 b"garbage (deleted)"]
        self.assertEqual(self.mappings(lines), 4 * self.charge)

    def test_measured_where_map_files_can_be_stat_ed(self):
        st = mock.Mock(st_dev=os.makedev(8, 1), st_ino=9, st_blocks=8)
        self.assertEqual(self.mappings([maps_line(0x7f00000, b"08:01", 9, b"/t/x (deleted)")],
                                       stat=mock.Mock(return_value=st)), 8 * 512)

    def test_map_files_name_format(self):
        calls = []

        def stat(path):
            calls.append(path)
            raise OSError(errno.EACCES, "denied")
        self.mappings([b"00400000-00401000 r--p 00000000 08:01 9 /t/x (deleted)"],
                      stat=mock.Mock(side_effect=stat))
        self.assertEqual(calls, ["/proc/1/map_files/400000-401000"])

    def test_stat_of_another_file_is_not_trusted(self):
        # The mapping changed between reading maps and stat: charge the bound.
        st = mock.Mock(st_dev=os.makedev(8, 1), st_ino=10, st_blocks=8)
        self.assertEqual(self.mappings([maps_line(0x7f00000, b"08:01", 9, b"/t/x (deleted)")],
                                       stat=mock.Mock(return_value=st)), self.charge)

    def test_large_existing_file_raises_the_charge(self):
        path = os.path.join(self.dir, "big")
        with open(path, "wb") as fh:
            fh.truncate(5 * sandbox.FILE_SIZE_LIMIT)   # sparse; holes can be filled via mmap
        meter = isolation._WriteMeter([self.dir])
        self.assertEqual(meter.file_charge,
                         5 * sandbox.FILE_SIZE_LIMIT + isolation.UNMEASURED_FILE_MARGIN)

    def test_unreadable_descriptor_charged(self):
        real_stat = os.stat

        def stat(path, *a, **k):
            if path.startswith("/proc/1/task/1/fd/"):
                raise OSError(errno.EACCES, "denied")
            return real_stat(path, *a, **k)
        listdir = mock.Mock(side_effect=lambda path: ["1"] if path.endswith("/task") else ["3", "4"])
        with mock.patch.object(isolation.os, "listdir", listdir), \
                mock.patch.object(isolation.os, "stat", side_effect=stat), \
                mock.patch.object(isolation._WriteMeter, "_task_state", return_value="live"), \
                mock.patch("builtins.open", mock.mock_open(read_data=b"00400000-00401000 r--p 0 08:01 1 /bin/x\n")):
            self.assertEqual(self.meter._nameless(1), 2 * self.charge)

    def test_closed_descriptor_skipped(self):
        listdir = mock.Mock(side_effect=lambda path: ["1"] if path.endswith("/task") else ["3"])
        with mock.patch.object(isolation.os, "listdir", listdir), \
                mock.patch.object(isolation.os, "stat", side_effect=FileNotFoundError()), \
                mock.patch.object(isolation._WriteMeter, "_task_state", return_value="live"), \
                mock.patch("builtins.open", mock.mock_open(read_data=b"00400000-00401000 r--p 0 08:01 1 /bin/x\n")):
            self.assertEqual(self.meter._nameless(1), 0)

    def test_exhaustion(self):
        # Three unmeasurable files fit in the 256 MiB budget; a fourth doesn't.
        def run(n):
            lines = [maps_line(0x7f00000 + i * 0x1000, b"08:01", 100 + i, b"/t/f (deleted)", b"r--p")
                     for i in range(n)]
            # One live thread with an empty descriptor table (the meter reads
            # every task under /proc/<pid>/task since the F-1 remediation).
            listdir = mock.Mock(side_effect=lambda path: ["1"] if path.endswith("/task") else [])
            with mock.patch.object(isolation.os, "listdir", listdir), \
                    mock.patch.object(isolation._WriteMeter, "_task_state", return_value="live"):
                with mock.patch("builtins.open", mock.mock_open(read_data=b"\n".join(lines))), \
                        mock.patch.object(isolation.os, "stat",
                                          side_effect=OSError(errno.EACCES, "denied")):
                    self.meter._check(1)
        run(3)
        with self.assertRaises(isolation.WorkerError) as cm:
            run(4)
        self.assertIn("write limit exceeded", cm.exception.message)


# ------------------------------------------------------------------ live
# Run inside the sandboxed worker (plugin and test runner alike). Each mode
# keeps COUNT files of MIB MiB allocated in `base` by one holder, then
# waits; a refused system call is reported as {"refused": errno}.
HOLD = r'''
import ctypes, errno as _errno, os, socket, struct, time

def _libc():
    libc = ctypes.CDLL(None, use_errno=True)
    libc.mmap.restype = ctypes.c_void_p
    libc.mmap.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int, ctypes.c_int,
                          ctypes.c_int, ctypes.c_long]
    libc.mremap.restype = ctypes.c_void_p
    libc.mremap.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_size_t, ctypes.c_int]
    libc.syscall.restype = ctypes.c_long
    return libc

def _filled(path, mib):
    fd = os.open(path, os.O_CREAT | os.O_RDWR, 0o600)
    chunk = b"x" * (1 << 20)
    for _ in range(mib):
        os.write(fd, chunk)
    return fd

def _map(libc, fd, prot, flags, length=4096):
    addr = libc.mmap(None, length, prot, flags, fd, 0)
    if addr in (None, ctypes.c_void_p(-1).value):
        raise OSError(ctypes.get_errno(), "mmap")
    return addr

def hold(mode, base, count, mib, seconds):
    libc = _libc()
    keep = []
    SHARED, PRIVATE, R, RW = 1, 2, 1, 3
    st = os.statvfs(base)
    free0 = st.f_bavail * st.f_frsize
    try:
        for i in range(count):
            path = os.path.join(base, "h%05d" % i)
            if mode == "fallocate":   # KEEP_SIZE: blocks past the end, size stays 0
                fd = os.open(path, os.O_CREAT | os.O_RDWR, 0o600)
                if libc.fallocate(fd, 1, ctypes.c_long(0), ctypes.c_long(mib << 20)) != 0:
                    raise OSError(ctypes.get_errno(), "fallocate")
                keep.append(_map(libc, fd, R, PRIVATE))
                os.close(fd); os.unlink(path)
                continue
            if mode == "landlock":   # held only by Landlock domains, no descriptor
                # Up to 4 files per layer (under the write limit while still
                # named); each layer handles only EXECUTE, so the worker can
                # still write the next batch. Landlock allows 16 layers.
                if i % 4 == 0:
                    batch = [os.path.join(base, "h%05d" % j) for j in range(i, min(i + 4, count))]
                    fds = [_filled(p, mib) for p in batch]
                    attr = struct.pack("QQQ", 1, 0, 0)   # handled: EXECUTE
                    rs = libc.syscall(444, ctypes.c_char_p(attr), ctypes.c_size_t(8), 0)
                    if rs < 0:
                        raise OSError(ctypes.get_errno(), "landlock_create_ruleset")
                    for fd in fds:   # struct landlock_path_beneath_attr (packed)
                        rule = struct.pack("=Qi", 1, fd)
                        if libc.syscall(445, rs, 1, ctypes.c_char_p(rule), 0) != 0:
                            raise OSError(ctypes.get_errno(), "landlock_add_rule")
                    if libc.syscall(446, rs, 0) != 0:
                        raise OSError(ctypes.get_errno(), "landlock_restrict_self")
                    os.close(rs)
                    for fd, p in zip(fds, batch):
                        os.close(fd)
                        os.unlink(p)
                    time.sleep(0.2)   # let the meter see that nothing is named any more
                continue
            if mode == "scm":   # the descriptor in flight in a socket
                a, b = socket.socketpair()
                keep += [a, b]
                fd = _filled(path, mib)
                a.sendmsg([b"x"], [(socket.SOL_SOCKET, socket.SCM_RIGHTS, struct.pack("i", fd))])
                os.close(fd); os.unlink(path)
                continue
            fd = _filled(path, mib)
            if mode == "fdkeep":   # descriptor kept after unlink
                keep.append(fd); os.unlink(path)
                continue
            if mode == "shared4k":   # the original F5 residual
                keep.append(_map(libc, fd, R, SHARED))
            elif mode in ("private4k", "tiny"):
                keep.append(_map(libc, fd, R, PRIVATE))
            elif mode == "multi":   # simultaneous shared and private mappings of one file
                keep += [_map(libc, fd, R, SHARED), _map(libc, fd, R, PRIVATE),
                         _map(libc, fd, RW, SHARED)]
            elif mode == "mremap":   # move the mapping around after unlinking
                addr = _map(libc, fd, R, PRIVATE)
                os.close(fd); os.unlink(path)
                for _ in range(20):
                    addr = libc.mremap(addr, 4096, 8192, 1)   # MREMAP_MAYMOVE
                    addr = libc.mremap(addr, 8192, 4096, 1)
                keep.append(addr)
                continue
            elif mode == "churn":   # create and delete freely around each held file
                keep.append(_map(libc, fd, R, PRIVATE))
                for j in range(5):
                    t = os.path.join(base, "t%05d" % j)
                    tfd = _filled(t, 8)
                    a = _map(libc, tfd, R, PRIVATE)
                    os.close(tfd); os.unlink(t)
                    libc.munmap(ctypes.c_void_p(a), 4096)
            else:
                raise ValueError(mode)
            os.close(fd)
            os.unlink(path)
    except OSError as exc:
        if exc.errno in (_errno.EACCES, _errno.EOPNOTSUPP, _errno.EPERM):
            return {"refused": exc.errno, "call": str(exc), "held": len(keep)}
        raise
    os.sync()
    st = os.statvfs(base)
    time.sleep(seconds)
    # Free space lost while every name is gone: what the holders retain.
    return {"held": count, "retained_mib": (free0 - st.f_bavail * st.f_frsize) >> 20}
'''

PLUGIN = "import json\n" + HOLD + r'''

class Plugin(Agent):
    name = "probe"
    description = "F5 remediation probe"
    def run(self, task, ctx):
        mode, where, count, mib, seconds = task.split()
        base = ctx.temp_dir if where == "temp" else ctx.output_dir
        return Result(json.dumps(hold(mode, base, int(count), int(mib), float(seconds))))
'''

CAUGHT = ("shared4k", "private4k", "multi", "mremap", "churn", "fdkeep")
REFUSED = {"scm": errno.EACCES, "landlock": errno.EACCES, "fallocate": errno.EOPNOTSUPP}


def map_files_visible() -> bool:
    """Whether this process can stat another process's map_files entries
    (root normally can, other users can't). Measured, not assumed."""
    child = subprocess.Popen(
        [sys.executable, "-c", textwrap.dedent("""
            import mmap, os, sys, tempfile
            fd, path = tempfile.mkstemp(); os.write(fd, b"x" * 4096)
            m = mmap.mmap(fd, 4096, mmap.MAP_PRIVATE, mmap.PROT_READ)
            os.close(fd); os.unlink(path)
            print("ready", flush=True); sys.stdin.read()""")],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE)
    try:
        child.stdout.readline()
        with open(f"/proc/{child.pid}/maps", "rb") as fh:
            line = next(x for x in fh.read().splitlines() if x.endswith(b" (deleted)"))
        start, end = (int(x, 16) for x in line.split()[0].split(b"-"))
        try:
            os.stat(f"/proc/{child.pid}/map_files/{start:x}-{end:x}")
            return True
        except OSError:
            return False
    finally:
        child.stdin.close()
        child.wait()


@needs_sandbox
class F5LivePluginTest(RemediationTest):
    """Real plugin workers on this kernel, through the CLI."""
    COUNT, MIB = 5, 60   # 300 MiB held against the 256 MiB limit

    def run_mode(self, mode, count=None, mib=None, where="temp", seconds=20,
                 caps=("temp_storage",), **approve):
        self.make(caps=caps, source=PLUGIN)
        self.approve(caps=caps, timeout=60, **approve)
        private = self.mkdir(f"tmproot-{mode}-{time.monotonic_ns()}")
        start = time.monotonic()
        with mock.patch.object(tempfile, "tempdir", private):
            code, out, err = self.run_probe(
                f"{mode} {where} {count or self.COUNT} {mib or self.MIB} {seconds}")
        elapsed = time.monotonic() - start
        # Worker termination and cleanup: nothing of the worker is left.
        self.assertEqual(os.listdir(private), [], "temp storage or working directory left behind")
        return code, out, err, elapsed

    def assert_caught(self, mode, **kw):
        code, out, err, elapsed = self.run_mode(mode, **kw)
        self.assertEqual(code, 3, f"{mode}: not caught: {out} {err}")
        self.assertIn("write limit exceeded", err, mode)
        self.assertIn("worker killed", err, mode)
        self.assertLess(elapsed, 15, f"{mode}: killed only after the hold")

    def test_caught_in_temp_storage(self):
        for mode in CAUGHT:
            with self.subTest(mode=mode):
                self.assert_caught(mode)

    def test_caught_in_output_directory(self):
        for mode in ("shared4k", "private4k"):
            with self.subTest(mode=mode):
                out_dir = self.mkdir(f"out-{mode}")
                self.assert_caught(mode, where="out", caps=("write_output",), output_dir=out_dir)
                # Deleted files are gone with the worker; at most the file it
                # was writing when killed is left (the output directory is
                # the user's and is not emptied).
                left = [os.lstat(os.path.join(out_dir, f)).st_blocks * 512 for f in os.listdir(out_dir)]
                self.assertLessEqual(len(left), 1, left)
                self.assertLessEqual(sum(left), sandbox.FILE_SIZE_LIMIT)

    def test_hidden_holders_refused(self):
        for mode, err_no in REFUSED.items():
            with self.subTest(mode=mode):
                code, out, err, _ = self.run_mode(mode, count=1, seconds=0)
                self.assertEqual(code, 0, err)
                got = json.loads(out)
                self.assertEqual(got.get("refused"), err_no, got)

    def test_permission_difference_for_small_files(self):
        # Four 1 MiB deleted files held by private mappings. Where map_files
        # can be stat'ed (root) they are measured: 4 MiB, allowed. Elsewhere
        # each is charged the 65 MiB bound: 260 MiB, refused. This is the
        # cost of the conservative rule, shown rather than hidden.
        code, out, err, _ = self.run_mode("tiny", count=4, mib=1, seconds=1)
        if map_files_visible():
            self.assertEqual(code, 0, err)
            self.assertEqual(json.loads(out)["held"], 4)
        else:
            self.assertEqual(code, 3, out)
            self.assertIn("write limit exceeded", err)

    def test_within_budget_allowed(self):
        code, out, err, _ = self.run_mode("tiny", count=3, mib=1, seconds=1)
        self.assertEqual(code, 0, err)
        self.assertEqual(json.loads(out)["held"], 3)


RUNNER_TEST = HOLD + r'''
import json, tempfile, unittest

class T(unittest.TestCase):
    def test_hold(self):
        print(json.dumps(hold("MODE", tempfile.gettempdir(), COUNT, MIB, 20)))
'''


@unittest.skipUnless(HAS_SANDBOX, "needs Landlock ABI >= 4 and seccomp on x86_64")
class F5LiveRunnerTest(unittest.TestCase):
    """The same holders in code under test, through the sandboxed test runner."""

    def setUp(self):
        self.base = tempfile.mkdtemp(prefix="xxagi-f5run-")
        self.addCleanup(_remove_tree, self.base)
        self.proj = os.path.join(self.base, "proj")
        os.makedirs(os.path.join(self.proj, "tests"))
        open(os.path.join(self.proj, "tests", "__init__.py"), "w").close()
        self.policy = TestPolicy((self.proj,))

    def run_mode(self, mode, count=5, mib=60):
        with open(os.path.join(self.proj, "tests", "test_hold.py"), "w") as fh:
            fh.write(RUNNER_TEST.replace("MODE", mode).replace("COUNT", str(count))
                     .replace("MIB", str(mib)))
        start = time.monotonic()
        rep = run_tests({"workspace": self.proj, "start_dir": "tests", "timeout": 60}, self.policy)
        return rep, time.monotonic() - start

    def test_caught(self):
        for mode in ("shared4k", "private4k", "multi"):
            with self.subTest(mode=mode):
                rep, elapsed = self.run_mode(mode)
                self.assertEqual(rep.status, "resource_limit", rep.to_json())
                self.assertIn("write limit exceeded", rep.message)
                self.assertEqual(rep.cleanup, "removed")
                self.assertLess(elapsed, 15)

    def test_refused(self):
        for mode, err_no in REFUSED.items():
            with self.subTest(mode=mode):
                rep, _ = self.run_mode(mode, count=1)
                self.assertEqual(rep.status, "passed", rep.to_json())
                self.assertIn(f'"refused": {err_no}', rep.output)
                self.assertEqual(rep.cleanup, "removed")

    def test_cleanup_failure_after_kill_reported(self):
        import glob
        pattern = os.path.join(tempfile.gettempdir(), "xxagi-[wt]*-*")   # worker-*, testrun-*
        before = set(glob.glob(pattern))
        rep = None
        try:
            with mock.patch.object(isolation, "_remove_tree", lambda p: False):
                rep, _ = self.run_mode("private4k")
            self.assertEqual(rep.status, "resource_limit")
            self.assertTrue(rep.cleanup.startswith("left: "), rep.cleanup)
            left = rep.cleanup[len("left: "):]
            # The worker is dead, so the deleted files are freed; only names remain.
            self.assertTrue(_remove_tree(left))
        finally:   # also when an assertion fails (F-1 branch: test hygiene)
            for leftover in set(glob.glob(pattern)) - before:
                _remove_tree(leftover)


if __name__ == "__main__":
    unittest.main()
