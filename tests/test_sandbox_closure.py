"""Stage 0.3.2 closure: regression tests for the findings of the audit of 85efcf7.

F1  prlimit64 on another process (a lowered RLIMIT_CPU makes the kernel kill it)
F2  the write limit was not sampled once the worker closed its pipes
F3  scheduling and I/O priority of other same-UID processes
F4  deeply nested directories broke cleanup and measurement
F5  shared mappings of deleted files were invisible to the write limit
F6  the after-exit write-limit message said "worker killed"

Also covered: System V IPC, POSIX message queues and keyrings, which are
shared with other processes of the user and not mediated by Landlock.

Layers as in test_sandbox_remediation: the BPF program evaluated rule by
rule (no kernel needed, never skipped); the worker's sandbox functions in a
clean child against real victim processes, with the ruleset as the kernel
offers it and forced to ABI 5; and real workers through the CLI.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

from helpers import HAS_SANDBOX, SRC
from test_sandbox_remediation import ALLOW, DENY, SELF, RemediationTest, bpf_eval

from xxagi import isolation, sandbox

needs_sandbox = unittest.skipUnless(HAS_SANDBOX, "needs Landlock ABI >= 4 and seccomp on x86_64")
OTHER = (1, SELF + 1, 0x7FFFFFFF, -1, -SELF)
# x86_64 numbers (arch/x86/entry/syscalls/syscall_64.tbl), written out here
# rather than read from sandbox._NR, so a wrong or missing entry there fails
# a test instead of being checked against itself.
NUM = {"ptrace": 101, "setpriority": 141, "sched_setparam": 142, "sched_setscheduler": 144,
       "sched_setaffinity": 203, "ioprio_set": 251, "migrate_pages": 256, "move_pages": 279,
       "perf_event_open": 298, "prlimit64": 302, "process_vm_readv": 310,
       "process_vm_writev": 311, "kcmp": 312, "sched_setattr": 314, "process_madvise": 440,
       "process_mrelease": 448, "shmget": 29, "shmat": 30, "shmctl": 31, "semget": 64,
       "semop": 65, "semctl": 66, "shmdt": 67, "msgget": 68, "msgsnd": 69, "msgrcv": 70,
       "msgctl": 71, "semtimedop": 220, "mq_open": 240, "mq_unlink": 241, "mq_timedsend": 242,
       "mq_timedreceive": 243, "mq_notify": 244, "mq_getsetattr": 245, "add_key": 248,
       "request_key": 249, "keyctl": 250}


class CrossProcessPolicyTest(unittest.TestCase):
    """F1, F3 and shared IPC: the installed program, rule by rule."""

    def check(self, expected, nr, *args):
        for tcp in (False, True):
            got = bpf_eval(sandbox._seccomp_program(tcp, SELF), nr, args)
            self.assertEqual(got, expected, f"nr={nr} args={args} tcp={tcp}: {got:#x}")

    def test_f1_prlimit_only_on_self(self):
        for pid in (0, SELF, (1 << 32) | SELF):
            self.check(ALLOW, NUM["prlimit64"], pid, 0, 0x1000, 0)
        for pid in OTHER:
            self.check(DENY, NUM["prlimit64"], pid, 0, 0x1000, 0)
            self.check(DENY, NUM["prlimit64"], pid, 0, 0, 0x1000)   # reading is refused too

    def test_f3_scheduling_only_on_self(self):
        for name in ("sched_setparam", "sched_setscheduler", "sched_setaffinity", "sched_setattr"):
            with self.subTest(name):
                self.check(ALLOW, NUM[name], 0, 0, 0)
                self.check(ALLOW, NUM[name], SELF, 0, 0)
                for pid in OTHER:
                    self.check(DENY, NUM[name], pid, 0, 0)

    def test_f3_priorities_only_on_self(self):
        # setpriority(which, who, prio): PRIO_PROCESS 0, PRIO_PGRP 1, PRIO_USER 2.
        # ioprio_set(which, who, prio): IOPRIO_WHO_PROCESS 1, PGRP 2, USER 3.
        for name, process, others in (("setpriority", 0, (1, 2, 3)), ("ioprio_set", 1, (0, 2, 3))):
            with self.subTest(name):
                self.check(ALLOW, NUM[name], process, 0, 19)
                self.check(ALLOW, NUM[name], process, SELF, 19)
                for who in OTHER:
                    self.check(DENY, NUM[name], process, who, 19)
                for which in others:
                    for who in (0, SELF):
                        self.check(DENY, NUM[name], which, who, 19)

    def test_other_process_access_always_denied(self):
        for name in ("ptrace", "process_vm_readv", "process_vm_writev", "kcmp", "migrate_pages",
                     "move_pages", "perf_event_open", "process_madvise", "process_mrelease"):
            with self.subTest(name):
                self.check(DENY, NUM[name], SELF, 0, 0)
                self.check(DENY, NUM[name], 0, 0, 0)

    def test_shared_ipc_and_keyrings_denied(self):
        for name in ("shmget", "shmat", "shmctl", "shmdt", "semget", "semop", "semctl",
                     "semtimedop", "msgget", "msgsnd", "msgrcv", "msgctl", "mq_open", "mq_unlink",
                     "mq_timedsend", "mq_timedreceive", "mq_notify", "mq_getsetattr", "add_key",
                     "request_key", "keyctl"):
            with self.subTest(name):
                self.check(DENY, NUM[name], 0, 0, 0)

    def test_numbers_match_the_filter_table(self):
        for name, nr in NUM.items():
            self.assertEqual(sandbox._NR.get(name), nr, name)

    def test_ordinary_calls_still_allowed(self):
        # read write open close mmap mprotect munmap getpid getrlimit
        # setrlimit gettid clock_gettime exit_group getpriority
        for nr in (0, 1, 2, 3, 9, 10, 11, 39, 97, 160, 186, 228, 231, 140):
            self.check(ALLOW, nr, 0, 0, 0)


CROSS_PROCESS = r'''
import ctypes, json, os, resource, signal, struct, subprocess, sys, time
sys.path.insert(0, sys.argv[1])
from xxagi import sandbox
if sys.argv[2] != "real":
    sandbox.landlock_abi = lambda: int(sys.argv[2])
libc = ctypes.CDLL(None, use_errno=True)
libc.syscall.restype = ctypes.c_long
def sc(*a):
    r = libc.syscall(*[ctypes.c_long(x) for x in a])
    if r < 0:
        e = ctypes.get_errno(); raise OSError(e, os.strerror(e))
    return r
ONE = ctypes.create_string_buffer(struct.pack("QQ", 1, 1))        # rlimit {1, 1}
OUT = ctypes.create_string_buffer(16)
ZERO = ctypes.create_string_buffer(64)                              # sched_param / attr
MASK = ctypes.create_string_buffer(struct.pack("Q", 1))             # CPU 0
VECTORS = [
    ("prlimit RLIMIT_CPU=1", lambda v: sc(302, v, resource.RLIMIT_CPU, ctypes.addressof(ONE), 0)),
    ("prlimit read", lambda v: sc(302, v, resource.RLIMIT_CPU, 0, ctypes.addressof(OUT))),
    ("setpriority PRIO_PROCESS", lambda v: sc(141, 0, v, 19)),
    ("setpriority PRIO_PGRP", lambda v: sc(141, 1, v, 19)),
    ("setpriority PRIO_USER", lambda v: sc(141, 2, os.getuid(), 19)),
    ("sched_setaffinity", lambda v: sc(203, v, 8, ctypes.addressof(MASK))),
    ("sched_setscheduler SCHED_IDLE", lambda v: sc(144, v, 5, ctypes.addressof(ZERO))),
    ("sched_setparam", lambda v: sc(142, v, ctypes.addressof(ZERO))),
    ("ioprio_set idle", lambda v: sc(251, 1, v, 3 << 13)),
    ("ioprio_set user", lambda v: sc(251, 3, os.getuid(), 3 << 13)),
    ("ptrace attach", lambda v: sc(101, 16, v, 0, 0)),
    ("process_vm_readv", lambda v: sc(310, v, 0, 0, 0, 0, 0)),
]
SHARED = [
    ("shmget", lambda: sc(29, 0, 4096, 0o1600)),         # IPC_PRIVATE, IPC_CREAT|0600
    ("msgget", lambda: sc(68, 0, 0o1600)),
    ("semget", lambda: sc(64, 0, 1, 0o1600)),
    ("mq_open", lambda: sc(240, ctypes.addressof(ctypes.create_string_buffer(b"xxq")), 0o100 | 2, 0o600, 0)),
    ("keyctl", lambda: sc(250, 0, -4, 0)),               # KEYCTL_GET_KEYRING_ID, user keyring
    ("add_key", lambda: sc(248, ctypes.addressof(ctypes.create_string_buffer(b"user")),
                           ctypes.addressof(ctypes.create_string_buffer(b"xx")), 0, 0, -4)),
]
BUSY = "import time\nend = time.monotonic() + 60\nwhile time.monotonic() < end: pass"
victims = [subprocess.Popen([sys.executable, "-c", BUSY], start_new_session=True) for _ in VECTORS]
def state(p):
    return {"nice": os.getpriority(os.PRIO_PROCESS, p), "policy": os.sched_getscheduler(p),
            "affinity": sorted(os.sched_getaffinity(p)),
            "cpu": resource.prlimit(p, resource.RLIMIT_CPU)}
time.sleep(0.3)
before = {name: state(v.pid) for (name, _), v in zip(VECTORS, victims)}
r, w = os.pipe()
pid = os.fork()
if pid == 0:
    os.close(r)
    out = {}
    try:
        sandbox.drop_capabilities()
        sandbox.set_no_new_privs()
        rep = sandbox.apply_landlock([], [], None)
        rep.update(sandbox.apply_seccomp(False))
        out["_ruleset"] = {k: rep.get(k) for k in ("landlock_abi", "scoped", "seccomp",
                                                   "other_processes_unchangeable")}
        for (name, fn), v in zip(VECTORS, victims):
            try:
                fn(v.pid); out[name] = "succeeded"
            except OSError as e:
                out[name] = "errno %d" % e.errno
        for name, fn in SHARED:
            try:
                fn(); out[name] = "succeeded"
            except OSError as e:
                out[name] = "errno %d" % e.errno
        me = os.getpid()
        own = {}
        soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
        lower = ctypes.create_string_buffer(struct.pack("QQ", soft - 1, hard))
        sc(302, 0, resource.RLIMIT_NOFILE, ctypes.addressof(lower), 0)
        sc(302, me, resource.RLIMIT_NOFILE, 0, ctypes.addressof(OUT))
        own["prlimit"] = struct.unpack("QQ", OUT.raw)[0] == soft - 1
        sc(141, 0, 0, 5); sc(141, 0, me, 6)
        own["nice"] = os.getpriority(os.PRIO_PROCESS, 0)
        cpus = sorted(os.sched_getaffinity(0))
        os.sched_setaffinity(0, cpus[:1]); os.sched_setaffinity(me, cpus)
        own["affinity"] = sorted(os.sched_getaffinity(0)) == cpus
        sc(251, 1, 0, 2 << 13 | 7); sc(251, 1, me, 2 << 13 | 7)
        own["ioprio"] = "ok"
        out["_self"] = own
    except BaseException as e:
        out["_error"] = repr(e)
    os.write(w, json.dumps(out).encode())
    os._exit(0)
os.close(w)
os.waitpid(pid, 0)
res = json.loads(os.read(r, 1 << 16))
time.sleep(2.5)   # a victim with RLIMIT_CPU 1 that has used ~2 s of CPU is dead by now
res["_victims"] = {}
for (name, _), v in zip(VECTORS, victims):
    alive = v.poll() is None
    res["_victims"][name] = {"alive": alive, "unchanged": alive and state(v.pid) == before[name]}
for v in victims:
    v.kill()
print(json.dumps(res))
'''


@needs_sandbox
class CrossProcessTest(unittest.TestCase):
    """F1, F3: real victims, one per call, with the ruleset at ABI 5 and as offered."""

    def test_no_change_reaches_another_process(self):
        for abi in ("5", "real"):
            with self.subTest(ruleset=abi):
                p = subprocess.run([sys.executable, "-I", "-c", CROSS_PROCESS, SRC, abi],
                                   capture_output=True, text=True, timeout=120)
                self.assertEqual(p.returncode, 0, p.stderr)
                res = json.loads(p.stdout)
                self.assertNotIn("_error", res)
                self.assertTrue(res["_ruleset"]["seccomp"])
                self.assertTrue(res["_ruleset"]["other_processes_unchangeable"])
                for name, st in res["_victims"].items():
                    self.assertEqual(res[name], "errno 13", name)
                    self.assertTrue(st["alive"], f"{name}: victim died")
                    self.assertTrue(st["unchanged"], f"{name}: victim changed")
                for name in ("shmget", "msgget", "semget", "mq_open", "keyctl", "add_key"):
                    self.assertEqual(res[name], "errno 13", name)
                own = res["_self"]
                self.assertTrue(own["prlimit"])
                self.assertEqual(own["nice"], 6)
                self.assertTrue(own["affinity"])
                self.assertEqual(own["ioprio"], "ok")


# ---------------------------------------------------------------- live worker
CLOSURE_PROBE = r'''
import ctypes, json, os, time

class Plugin(Agent):
    name = "probe"
    description = "0.3.2 closure probe"
    def run(self, task, ctx):
        cmd, _, arg = task.partition(" ")
        base = ctx.temp_dir if arg.startswith("temp") else ctx.output_dir
        args = arg.split()[1:]
        chunk = b"x" * (1 << 20)
        if cmd == "closewrite":   # close every pipe, then write; no reply is possible
            count, mib, hold = int(args[0]), int(args[1]), float(args[2])
            os.closerange(0, 64)
            for i in range(count):
                fd = os.open(os.path.join(base, "c%05d" % i), os.O_CREAT | os.O_WRONLY, 0o600)
                for _ in range(mib):
                    os.write(fd, chunk)
                os.close(fd)
            time.sleep(hold)
            os._exit(0)
        if cmd == "mmapdel":       # map, close, unlink, then write through the mapping
            count, mib, hold = int(args[0]), int(args[1]), float(args[2])
            libc = ctypes.CDLL(None, use_errno=True)
            libc.mmap.restype = ctypes.c_void_p
            libc.mmap.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int, ctypes.c_int,
                                  ctypes.c_int, ctypes.c_long]
            size = mib << 20
            for i in range(count):
                path = os.path.join(base, "m%05d" % i)
                fd = os.open(path, os.O_CREAT | os.O_RDWR, 0o600)
                os.ftruncate(fd, size)
                addr = libc.mmap(None, size, 3, 1, fd, 0)   # PROT_READ|WRITE, MAP_SHARED
                if addr in (None, ctypes.c_void_p(-1).value):
                    raise OSError(ctypes.get_errno(), "mmap")
                os.close(fd)
                os.unlink(path)
                ctypes.memset(addr, 0x78, size)
            time.sleep(hold)
            return Result(json.dumps({"mapped": count}))
        if cmd == "deep":          # nest directories without ever using a long path
            depth = int(args[0])
            os.chdir(base)
            for _ in range(depth):
                os.mkdir("d")
                os.chdir("d")
            return Result(json.dumps({"depth": depth}))
        return Result("unknown")
'''


@needs_sandbox
class ClosureWorkerTest(RemediationTest):
    MIB = 60

    def run_disk(self, spec, caps=("temp_storage",), **approve):
        self.make(caps=caps, source=CLOSURE_PROBE)
        self.approve(caps=caps, timeout=60, **approve)
        private = self.mkdir("tmproot")
        start = time.monotonic()
        with mock.patch.object(tempfile, "tempdir", private):
            code, out, err = self.run_probe(spec)
        elapsed = time.monotonic() - start
        self.assertEqual(os.listdir(private), [], "temp storage or working directory left behind")
        return code, out, err, elapsed

    def test_f2_writes_after_closing_pipes_are_limited(self):
        code, out, err, elapsed = self.run_disk(f"closewrite temp 8 {self.MIB} 20")
        self.assertEqual(code, 3, (out, err))
        self.assertIn("write limit exceeded", err)
        self.assertIn("worker killed", err)
        self.assertLess(elapsed, 15, "killed while running, not after the 20 s hold")

    def test_f2_output_directory_bounded_after_closing_pipes(self):
        out_dir = self.mkdir("out")
        code, out, err, _ = self.run_disk(f"closewrite out 40 {self.MIB} 20",
                                          caps=("write_output",), output_dir=out_dir)
        self.assertEqual(code, 3, (out, err))
        self.assertIn("write limit exceeded", err)
        left = sum(os.lstat(os.path.join(out_dir, n)).st_blocks * 512 for n in os.listdir(out_dir))
        # 256 MiB limit plus what fits between two samples; 0.3.2 left 19.9 GiB here.
        self.assertLess(left, 1024 << 20, f"{left >> 20} MiB left in the output directory")

    def test_f5_deleted_shared_mappings_counted(self):
        code, out, err, elapsed = self.run_disk(f"mmapdel temp 6 {self.MIB} 20")
        self.assertEqual(code, 3, (out, err))
        self.assertIn("write limit exceeded", err)
        self.assertLess(elapsed, 15)

    def test_f5_small_mapping_unaffected(self):
        code, out, err, _ = self.run_disk("mmapdel temp 2 8 0")
        self.assertEqual(code, 0, err)
        self.assertEqual(json.loads(out)["mapped"], 2)

    def test_f4_deep_tree_removed(self):
        # 1,500 levels: paths stay under PATH_MAX, so the meter measures
        # them; shutil.rmtree before Python 3.13 recursed past the limit here.
        code, out, err, _ = self.run_disk("deep temp 1500")
        self.assertEqual(code, 0, err)
        self.assertEqual(json.loads(out)["depth"], 1500)

    def test_f4_unmeasurable_tree_fails_closed(self):
        # 5,000 levels: deeper than PATH_MAX. The run fails as a write-limit
        # failure (not as a plugin exception) and everything is removed.
        code, out, err, _ = self.run_disk("deep temp 5000")
        self.assertEqual(code, 3, (out, err))
        self.assertIn("write limit: cannot measure", err)
        self.assertNotIn("exception", err)


class RemoveTreeTest(unittest.TestCase):
    """F4: _remove_tree on trees the worker could leave behind."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="xxagi-rmtree-test-")
        self.addCleanup(isolation._remove_tree, self.tmp)

    def nest(self, root, depth, name="d", lock=False):
        fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
        for _ in range(depth):
            os.mkdir(name, dir_fd=fd)
            with open(os.open("f", os.O_CREAT | os.O_WRONLY, 0o600, dir_fd=fd), "w") as fh:
                fh.write("x")
            child = os.open(name, os.O_RDONLY | os.O_DIRECTORY, dir_fd=fd)
            if lock:   # lock each level once its child exists (non-root needs write access first)
                os.fchmod(fd, 0)
            os.close(fd)
            fd = child
        os.close(fd)

    def test_deep_and_locked_tree(self):
        root = os.path.join(self.tmp, "t")
        os.mkdir(root)
        self.nest(root, 5000, lock=True)   # deeper than PATH_MAX and recursion limits
        self.assertTrue(isolation._remove_tree(root))
        self.assertFalse(os.path.lexists(root))

    def test_symlinks_removed_not_followed(self):
        keep = os.path.join(self.tmp, "keep")
        os.mkdir(keep)
        with open(os.path.join(keep, "precious"), "w") as fh:
            fh.write("x")
        root = os.path.join(self.tmp, "t")
        os.makedirs(os.path.join(root, "a"))
        os.symlink(keep, os.path.join(root, "a", "link"))
        os.symlink(os.path.join(keep, "precious"), os.path.join(root, "flink"))
        self.assertTrue(isolation._remove_tree(root))
        self.assertTrue(os.path.exists(os.path.join(keep, "precious")))
        self.assertFalse(os.path.lexists(root))

    def test_missing_and_plain_file(self):
        self.assertTrue(isolation._remove_tree(os.path.join(self.tmp, "none")))
        f = os.path.join(self.tmp, "file")
        open(f, "w").close()
        self.assertTrue(isolation._remove_tree(f))
        self.assertFalse(os.path.lexists(f))

    def test_unremovable_entry_ends_and_reports(self):
        root = os.path.join(self.tmp, "t")
        os.makedirs(os.path.join(root, "a", "b"))
        os.makedirs(os.path.join(root, "c"))
        real_rmdir = os.rmdir

        def rmdir(path, *, dir_fd=None):
            if path == "b":
                raise PermissionError(1, "refused")
            return real_rmdir(path, dir_fd=dir_fd)

        with mock.patch.object(isolation.os, "rmdir", rmdir):
            self.assertFalse(isolation._remove_tree(root))
        self.assertTrue(os.path.isdir(os.path.join(root, "a", "b")))
        self.assertFalse(os.path.lexists(os.path.join(root, "c")))
        self.assertTrue(isolation._remove_tree(root))


class MeterMessageTest(unittest.TestCase):
    """F4, F6: how the meter reports."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="xxagi-meter-test-")
        self.addCleanup(isolation._remove_tree, self.tmp)

    def test_after_exit_message(self):
        meter = isolation._WriteMeter([self.tmp])
        with mock.patch.object(isolation, "MAX_WRITE_BYTES", 1 << 20):
            with open(os.path.join(self.tmp, "big"), "wb") as fh:
                fh.write(b"x" * (2 << 20))
                fh.flush()
                os.fsync(fh.fileno())
            with self.assertRaises(isolation.WorkerError) as cm:
                meter.check(None)
        self.assertIn("write limit exceeded", cm.exception.message)
        self.assertIn("found after the worker exited", cm.exception.message)
        self.assertNotIn("worker killed", cm.exception.message)

    def test_unexpected_measuring_error_is_a_worker_error(self):
        meter = isolation._WriteMeter([self.tmp])
        with mock.patch.object(isolation._WriteMeter, "_walk", side_effect=RuntimeError("boom")):
            with self.assertRaises(isolation.WorkerError) as cm:
                meter.check(os.getpid())
        self.assertEqual(cm.exception.kind, "crash")
        self.assertIn("cannot measure", cm.exception.message)

    def test_stat_error_in_walk_is_a_worker_error(self):
        os.mkdir(os.path.join(self.tmp, "a"))
        meter = isolation._WriteMeter([self.tmp])

        class Entry:
            name, path = "x", os.path.join(self.tmp, "x")

            def stat(self, follow_symlinks=True):
                raise OSError(36, "File name too long")

        class It:   # what os.scandir returns: a context manager that iterates
            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

            def __iter__(self):
                return iter([Entry()])

        with mock.patch.object(isolation.os, "scandir", lambda p: It()):
            with self.assertRaises(isolation.WorkerError) as cm:
                meter.check(os.getpid())
        self.assertIn("File name too long", cm.exception.message)

    def test_deleted_mapping_parse(self):
        maps = (b"7f00-7f10 rw-s 00000000 08:01 1234 /tmp/x (deleted)\n"
                b"7f10-7f20 rw-s 00000000 08:01 1234 /tmp/x (deleted)\n"
                b"7f20-7f30 rw-p 00000000 08:01 999 /tmp/private (deleted)\n"
                b"7f30-7f40 rw-s 00000000 00:01 77 /dev/zero (deleted)\n"
                b"7f40-7f50 rw-s 00000000 08:01 555 /tmp/named\n"
                b"7f50-7f60 rw-s 00000000 08:01 4321 /tmp/held (deleted)\n")
        meter = isolation._WriteMeter([self.tmp])
        opened = mock.mock_open(read_data=maps)
        with mock.patch("builtins.open", opened), \
                mock.patch.object(isolation.os, "stat", side_effect=OSError(1, "no")):
            got = meter._deleted_mappings(1, {(8, 1, 4321)})
        # F5 remediation (stricter than 0.3.2, which counted 0x20 here, the
        # mapped length of inode 1234, and skipped the private mapping):
        # inode 1234 once and the private inode 999, each charged the bound
        # for a file that can't be measured. /dev/zero, the named file and
        # the descriptor-held inode 4321 are still excluded.
        self.assertEqual(got, 2 * meter.file_charge)


if __name__ == "__main__":
    unittest.main()
