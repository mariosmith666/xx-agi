"""F-1 remediation: deleted files held by threads the write meter did not see.

Through the F5 remediation (d1bf01e) the meter read only /proc/<pid>/fd and
/proc/<pid>/maps, which describe the thread-group leader. When the main
thread exits (SYS_exit, not exit_group) while another thread keeps running,
both are empty, or unreadable for a non-root parent, and the read error was
excused as "process exiting". A second-review run held 480 MiB against the
256 MiB limit until the timeout. A thread created without CLONE_FILES has
its own descriptor table, visible only under /proc/<pid>/task/<tid>/fd
(review finding F-2).

The meter now measures every task under /proc/<pid>/task, and excuses a
read error only for a task whose own state shows it finished or released
its address space.

Layers:
* F1AccountingTest: the per-task rules with /proc replaced (simulation).
* F1LiveMeterTest: the meter on real processes on this kernel, outside the
  sandbox (no Landlock or seccomp needed).
* F1LivePluginTest, F1LiveRunnerTest: real sandboxed workers through the
  CLI and the test runner. Skipped, never passed, without the sandbox.
"""
from __future__ import annotations

import errno
import json
import os
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

from helpers import HAS_SANDBOX
from test_sandbox_remediation import RemediationTest

from xxagi import isolation
from xxagi.isolation import WorkerError, _remove_tree
from xxagi.testrunner import TestPolicy, run_tests

needs_sandbox = unittest.skipUnless(HAS_SANDBOX, "needs Landlock ABI >= 4 and seccomp on x86_64")
MIB = 1 << 20


# --------------------------------------------------------------- simulation
class FakeProc:
    """A /proc with tasks: {tid: {"state": ..., "fd": {...} | OSError,
    "maps": bytes | OSError}}. fd entries map a name to an os.stat result
    or an exception."""

    def __init__(self, tasks, task_list_error=None):
        self.tasks, self.task_list_error = tasks, task_list_error

    def listdir(self, path):
        parts = path.split("/")
        if path.endswith("/task"):
            if self.task_list_error:
                raise self.task_list_error
            return list(self.tasks)
        fd = self.tasks[parts[4]]["fd"]
        if isinstance(fd, Exception):
            raise fd
        return list(fd)

    def stat(self, path, *a, **k):
        parts = path.split("/")
        if len(parts) > 6 and parts[5] == "fd":
            got = self.tasks[parts[4]]["fd"][parts[6]]
            if isinstance(got, Exception):
                raise got
            return got
        raise OSError(errno.EACCES, "map_files not visible")

    def open(self, path, mode="r", *a, **k):
        parts = path.split("/")
        maps = self.tasks[parts[4]]["maps"]
        if isinstance(maps, Exception):
            raise maps
        return mock.mock_open(read_data=maps)()

    def state(self, pid, tid):
        return self.tasks[tid]["state"]

    def patches(self):
        return (mock.patch.object(isolation.os, "listdir", self.listdir),
                mock.patch.object(isolation.os, "stat", self.stat),
                mock.patch("builtins.open", self.open),
                mock.patch.object(isolation._WriteMeter, "_task_state", staticmethod(self.state)))


def deleted(ino, blocks=8 * MIB // 512):
    return mock.Mock(st_nlink=0, st_mode=0o100600, st_dev=os.makedev(8, 1), st_ino=ino,
                     st_blocks=blocks)


MAPS_PLAIN = b"00400000-00401000 r-xp 00000000 08:01 11 /usr/bin/python3\n"


def maps_deleted(ino):
    return MAPS_PLAIN + b"7f000000-7f001000 r--p 00000000 08:01 %d /t/x (deleted)\n" % ino


class F1AccountingTest(unittest.TestCase):
    """Per-task accounting with /proc replaced (simulation, not kernel evidence)."""

    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="xxagi-f1acct-")
        self.addCleanup(_remove_tree, self.dir)
        self.meter = isolation._WriteMeter([self.dir])
        self.charge = self.meter.file_charge

    def measure(self, tasks, **kw):
        fake = FakeProc(tasks, **kw)
        p = fake.patches()
        with p[0], p[1], p[2], p[3]:
            return self.meter._nameless(1)

    def test_leader_exited_other_thread_holds_by_descriptor(self):
        # The F-1 shape: the leader is a zombie with no table; thread 2 holds.
        got = self.measure({"1": {"state": "dead", "fd": OSError(errno.EACCES, "x"), "maps": b""},
                            "2": {"state": "live", "fd": {"3": deleted(5)}, "maps": MAPS_PLAIN}})
        self.assertEqual(got, 8 * MIB)

    def test_leader_exited_other_thread_holds_by_mapping(self):
        got = self.measure({"1": {"state": "dead", "fd": {}, "maps": b""},
                            "2": {"state": "live", "fd": {}, "maps": maps_deleted(6)}})
        self.assertEqual(got, self.charge)

    def test_separate_tables_each_counted_and_files_counted_once(self):
        got = self.measure({"1": {"state": "live", "fd": {"3": deleted(5)}, "maps": MAPS_PLAIN},
                            "2": {"state": "live", "fd": {"3": deleted(5), "4": deleted(7)},
                                  "maps": MAPS_PLAIN},
                            "3": {"state": "live", "fd": {"9": deleted(8)}, "maps": MAPS_PLAIN}})
        self.assertEqual(got, 3 * 8 * MIB)

    def test_descriptor_and_mapping_of_one_file_counted_once(self):
        got = self.measure({"1": {"state": "live", "fd": {}, "maps": maps_deleted(5)},
                            "2": {"state": "live", "fd": {"3": deleted(5)}, "maps": maps_deleted(5)}})
        self.assertEqual(got, 8 * MIB)

    def test_unreadable_table_of_running_thread_fails_closed(self):
        for err in (OSError(errno.EACCES, "denied"), OSError(errno.EIO, "io")):
            with self.subTest(err=err.errno), self.assertRaises(WorkerError) as cm:
                self.measure({"1": {"state": "live", "fd": {}, "maps": MAPS_PLAIN},
                              "2": {"state": "live", "fd": err, "maps": MAPS_PLAIN}})
            self.assertIn("cannot read the worker's open files (thread 2", cm.exception.message)

    def test_unknown_state_fails_closed(self):
        with self.assertRaises(WorkerError):
            self.measure({"1": {"state": "unknown", "fd": OSError(errno.EACCES, "x"),
                                "maps": MAPS_PLAIN}})
        with self.assertRaises(WorkerError):   # maps unreadable, state unknown
            self.measure({"1": {"state": "unknown", "fd": {}, "maps": OSError(errno.EACCES, "x")}})

    def test_unknown_state_still_reads_mappings(self):
        got = self.measure({"1": {"state": "unknown", "fd": {}, "maps": maps_deleted(6)}})
        self.assertEqual(got, self.charge)

    def test_read_error_excused_only_for_finished_threads(self):
        for state in ("dead", "released", "gone"):
            with self.subTest(state=state):
                got = self.measure({
                    "1": {"state": state, "fd": OSError(errno.EACCES, "x"),
                          "maps": OSError(errno.EACCES, "x")},
                    "2": {"state": "live", "fd": {"3": deleted(5)}, "maps": MAPS_PLAIN}})
                self.assertEqual(got, 8 * MIB)

    def test_released_thread_still_counted_when_readable(self):
        # A thread in do_exit has released its address space but may still
        # hold its own table: whatever can be read is counted.
        got = self.measure({"1": {"state": "released", "fd": {"3": deleted(5)}, "maps": b""},
                            "2": {"state": "live", "fd": {}, "maps": MAPS_PLAIN}})
        self.assertEqual(got, 8 * MIB)

    def test_maps_from_next_thread_when_first_lost_its_address_space(self):
        tasks = {"1": {"state": "live", "fd": {}, "maps": b""},
                 "2": {"state": "live", "fd": {}, "maps": maps_deleted(6)}}
        fake = FakeProc(tasks)
        calls = {"n": 0}

        def state(pid, tid):   # thread 1 releases its mm while its maps are read
            calls["n"] += 1
            return "released" if tid == "1" and calls["n"] > 2 else "live"
        p = fake.patches()
        with p[0], p[1], p[2], mock.patch.object(isolation._WriteMeter, "_task_state",
                                                 staticmethod(state)):
            self.assertEqual(self.meter._nameless(1), self.charge)

    def test_empty_maps_of_running_thread_fails_closed(self):
        with self.assertRaises(WorkerError) as cm:
            self.measure({"1": {"state": "live", "fd": {}, "maps": b""}})
        self.assertIn("no memory map", cm.exception.message)

    def test_unreadable_maps_of_running_thread_fails_closed(self):
        with self.assertRaises(WorkerError):
            self.measure({"1": {"state": "dead", "fd": {}, "maps": b""},
                          "2": {"state": "live", "fd": {}, "maps": OSError(errno.EACCES, "x")}})

    def test_all_threads_finished(self):
        got = self.measure({"1": {"state": "dead", "fd": OSError(errno.EACCES, "x"), "maps": b""},
                            "2": {"state": "released", "fd": OSError(errno.EACCES, "x"),
                                  "maps": b""}})
        self.assertEqual(got, 0)

    def test_task_list(self):
        with self.assertRaises(WorkerError) as cm:
            self.measure({}, task_list_error=OSError(errno.EACCES, "denied"))
        self.assertIn("cannot list the worker's threads", cm.exception.message)
        self.assertEqual(self.measure({}, task_list_error=FileNotFoundError()), 0)

    def test_too_many_threads(self):
        tasks = {str(i): {"state": "live", "fd": {}, "maps": MAPS_PLAIN}
                 for i in range(isolation.MAX_WORKER_THREADS + 1)}
        with self.assertRaises(WorkerError) as cm:
            self.measure(tasks)
        self.assertIn("too many to measure", cm.exception.message)
        del tasks["0"]
        self.assertEqual(self.measure(tasks), 0)

    def test_task_state_parsing(self):
        # After the name: state (field 3), 19 more fields, vsize (field 23).
        cases = {"1 (py) S " + "0 " * 19 + "4096 0": "live",
                 "1 (a) b) R " + "0 " * 19 + "4096 0": "live",   # ')' in the name
                 "1 (py) Z " + "0 " * 19 + "4096 0": "dead",
                 "1 (py) X " + "0 " * 19 + "0 0": "dead",
                 "1 (py) R " + "0 " * 19 + "0 0": "released",
                 "1 (py) R 0": "unknown",
                 "garbage": "unknown"}
        for text, want in cases.items():
            with self.subTest(text=text), mock.patch("builtins.open", mock.mock_open(read_data=text)):
                self.assertEqual(isolation._WriteMeter._task_state(1, "1"), want)
        for exc, want in ((FileNotFoundError(), "gone"), (ProcessLookupError(), "gone"),
                          (PermissionError(), "unknown")):
            with self.subTest(exc=exc), mock.patch("builtins.open", side_effect=exc):
                self.assertEqual(isolation._WriteMeter._task_state(1, "1"), want)


# ---------------------------------------------------------------- live code
# Runs in the measured process (a plain child, a plugin worker, or code
# under test). Each mode keeps COUNT files of MIB MiB allocated in `base`,
# none of them reachable by name, then waits SECONDS.
THREADS = r'''
import ctypes, mmap, os, threading, time

_LIBC = ctypes.CDLL(None, use_errno=True)
_KEEP = []


def _filled(path, mib):
    fd = os.open(path, os.O_CREAT | os.O_RDWR, 0o600)
    chunk = b"x" * (1 << 20)
    for _ in range(mib):
        os.write(fd, chunk)
    os.unlink(path)
    return fd


def _hold(fd, how):
    if how == "map":
        _KEEP.append(mmap.mmap(fd, 4096, mmap.MAP_PRIVATE, mmap.PROT_READ))
        os.close(fd)
    else:
        _KEEP.append(fd)


def _exit_main_thread():
    _LIBC.syscall(60, 0)   # SYS_exit: only the calling thread ends


def _thread_without_files():
    """A thread (CLONE_THREAD, so the sandbox allows it) with its own copy
    of the descriptor table: clone without CLONE_FILES. It runs libc's
    pause(), no Python, until the process ends."""
    stack = mmap.mmap(-1, 1 << 16)
    _KEEP.append(stack)
    top = ctypes.addressof(ctypes.c_char.from_buffer(stack)) + (1 << 16)
    _LIBC.clone.restype = ctypes.c_int
    _LIBC.clone.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_int, ctypes.c_void_p]
    tid = _LIBC.clone(ctypes.cast(_LIBC.pause, ctypes.c_void_p), top,
                      0x100 | 0x800 | 0x10000, None)   # CLONE_VM | CLONE_SIGHAND | CLONE_THREAD
    if tid <= 0:
        raise OSError(ctypes.get_errno(), "clone")
    return tid


def threads(mode, base, count, mib, seconds, ready=None):
    """Modes (in the *-exitmain modes the main thread exits first, and the
    files are created afterwards, so nothing is ever held by the leader):
    exitmain-fd / exitmain-map: a second thread holds the files (descriptor
        or private mapping).
    multi: COUNT threads each hold one file (alternating fd and map) while
        the main thread waits.  multi-exitmain: the same after it exits.
    separate: the files are open only in a cloned thread's own descriptor
        table.  separate-exitmain: the same, then the main thread exits.
    writer-exitmain: after the main thread exits, a thread keeps writing
        named files.
    shutdown: no retention: COUNT threads create, delete and close small
        files and end while the result is returned (no false positive).
    `ready` is called once everything is held."""
    exitmain = mode.endswith("exitmain") or mode.startswith("exitmain")
    lock, done = threading.Lock(), []

    def one_ready(total):
        with lock:
            done.append(1)
            if len(done) == total and ready is not None:
                ready()

    def after_main():
        if exitmain:
            time.sleep(0.3)   # the main thread has exited by now

    def holder(how):
        after_main()
        for i in range(count):
            _hold(_filled(os.path.join(base, "h%d" % i), mib), how)
        one_ready(1)
        time.sleep(seconds)

    def multi_one(i):
        after_main()
        _hold(_filled(os.path.join(base, "m%d" % i), mib), "map" if i % 2 else "fd")
        one_ready(count)
        time.sleep(seconds)

    def writer():
        after_main()
        for i in range(count):
            with open(os.path.join(base, "w%d" % i), "wb") as fh:
                for _ in range(mib):
                    fh.write(b"x" * (1 << 20))
                    fh.flush()
        one_ready(1)
        time.sleep(seconds)

    if mode in ("exitmain-fd", "exitmain-map"):
        threading.Thread(target=holder, args=(mode.split("-")[1],), daemon=True).start()
    elif mode in ("multi", "multi-exitmain"):
        for i in range(count):
            threading.Thread(target=multi_one, args=(i,), daemon=True).start()
    elif mode in ("separate", "separate-exitmain"):
        fds = [_filled(os.path.join(base, "s%d" % i), mib) for i in range(count)]
        _thread_without_files()
        for fd in fds:
            os.close(fd)   # now open only in the other thread's table
        one_ready(1)
    elif mode == "writer-exitmain":
        threading.Thread(target=writer, daemon=True).start()
    elif mode == "shutdown":
        def churn(i):
            for j in range(20):
                p = os.path.join(base, "c%d-%d" % (i, j))
                fd = os.open(p, os.O_CREAT | os.O_RDWR, 0o600)
                os.write(fd, b"x" * 4096)
                os.unlink(p)
                os.close(fd)
            time.sleep(0.05 * (i % 4))
        for i in range(count):
            threading.Thread(target=churn, args=(i,), daemon=True).start()
        return {"mode": mode, "ok": True}
    else:
        raise ValueError(mode)
    if exitmain:
        _exit_main_thread()
    while len(done) < (count if mode.startswith("multi") else 1):
        time.sleep(0.01)
    time.sleep(seconds)
    return {"mode": mode, "held": count * mib}
'''

PLUGIN = "import json\n" + THREADS + r'''

class Plugin(Agent):
    name = "probe"
    description = "F-1 thread probe"
    def run(self, task, ctx):
        mode, count, mib, seconds = task.split()
        return Result(json.dumps(threads(mode, ctx.temp_dir, int(count), int(mib), float(seconds))))
'''

RETAINING = ("exitmain-fd", "exitmain-map", "multi", "multi-exitmain", "separate",
             "separate-exitmain", "writer-exitmain")


class F1LiveMeterTest(unittest.TestCase):
    """The meter on real processes on this kernel (no sandbox needed)."""

    def start(self, mode, count, mib, seconds=30):
        base = tempfile.mkdtemp(prefix="xxagi-f1live-")
        self.addCleanup(_remove_tree, base)
        code = THREADS + (
            "\nimport sys\n"
            "def ready():\n    print('ready', flush=True)\n"
            f"r = threads({mode!r}, {base!r}, {count}, {mib}, {seconds}, ready)\n"
            "print('done', flush=True)\n")
        proc = subprocess.Popen([sys.executable, "-I", "-c", code], stdout=subprocess.PIPE)
        self.addCleanup(self.stop, proc)
        self.assertEqual(proc.stdout.readline().strip(), b"ready")
        return proc, isolation._WriteMeter([base])

    @staticmethod
    def stop(proc):
        proc.kill()
        proc.wait()
        proc.stdout.close()

    def tasks(self, pid):
        return sorted(os.listdir(f"/proc/{pid}/task"))

    def leader_state(self, pid):
        return isolation._WriteMeter._task_state(pid, str(pid))

    def assert_measures(self, mode, count, mib, exitmain):
        proc, meter = self.start(mode, count, mib)
        if exitmain:   # in the separate modes the main thread signals, then exits
            deadline = time.monotonic() + 5
            while self.leader_state(proc.pid) != "dead" and time.monotonic() < deadline:
                time.sleep(0.01)
            self.assertEqual(self.leader_state(proc.pid), "dead", "main thread did not exit")
        self.assertGreater(len(self.tasks(proc.pid)), 1)
        held = count * mib * MIB
        got = meter._nameless(proc.pid)
        self.assertGreaterEqual(got, held, f"{mode}: {got} < {held}")
        meter.check(proc.pid)   # within budget: no error
        return got

    def test_main_thread_exits_thread_holds_by_descriptor(self):
        self.assert_measures("exitmain-fd", 3, 8, exitmain=True)

    def test_main_thread_exits_thread_holds_by_mapping(self):
        self.assert_measures("exitmain-map", 3, 8, exitmain=True)

    def test_threads_hold_different_files(self):
        self.assert_measures("multi", 6, 4, exitmain=False)
        self.assert_measures("multi-exitmain", 6, 4, exitmain=True)

    def test_separate_descriptor_table(self):
        got = self.assert_measures("separate", 3, 8, exitmain=False)
        self.assertEqual(got, 3 * 8 * MIB)   # exact: descriptors are measured
        self.assert_measures("separate-exitmain", 3, 8, exitmain=True)

    def test_shared_descriptor_table_counted_once(self):
        # Two Python threads share one table: each file once, not per thread.
        proc, meter = self.start("exitmain-fd", 3, 8)
        self.assertEqual(meter._nameless(proc.pid), 3 * 8 * MIB)

    def test_over_budget_raises(self):
        proc, meter = self.start("exitmain-fd", 5, 60)   # 300 MiB
        with self.assertRaises(WorkerError) as cm:
            meter.check(proc.pid)
        self.assertIn("write limit exceeded", cm.exception.message)

    def test_finished_process(self):
        proc, meter = self.start("exitmain-fd", 1, 1)
        proc.kill()
        deadline = time.monotonic() + 10
        while any(isolation._WriteMeter._task_state(proc.pid, t) not in ("dead", "gone")
                  for t in self.tasks(proc.pid)):
            self.assertLess(time.monotonic(), deadline)
            time.sleep(0.01)
        self.assertEqual(meter._nameless(proc.pid), 0)   # zombie: holds nothing
        proc.wait()
        self.assertEqual(meter._nameless(proc.pid), 0)   # reaped


# ------------------------------------------------------------------ sandbox
@needs_sandbox
class F1LivePluginTest(RemediationTest):
    """Real plugin workers on this kernel, through the CLI."""

    def run_mode(self, mode, count, mib, seconds=20, timeout=60):
        self.make(caps=("temp_storage",), source=PLUGIN)
        self.approve(caps=("temp_storage",), timeout=timeout)
        private = self.mkdir(f"tmproot-{mode}-{time.monotonic_ns()}")
        start = time.monotonic()
        with mock.patch.object(tempfile, "tempdir", private):
            code, out, err = self.run_probe(f"{mode} {count} {mib} {seconds}")
        elapsed = time.monotonic() - start
        self.assertEqual(os.listdir(private), [], "temp storage or working directory left behind")
        return code, out, err, elapsed

    def test_retention_by_threads_caught(self):
        # 300 MiB (separate: 5 x 60 MiB) against the 256 MiB limit.
        for mode in RETAINING:
            with self.subTest(mode=mode):
                count, mib = (5, 60) if mode != "multi" and mode != "multi-exitmain" else (6, 50)
                code, out, err, elapsed = self.run_mode(mode, count, mib)
                self.assertEqual(code, 3, f"{mode}: not caught: {out} {err}")
                self.assertIn("write limit exceeded", err, mode)
                self.assertIn("worker killed", err, mode)
                self.assertNotIn("timeout", err, mode)
                self.assertLess(elapsed, 15, f"{mode}: killed only after the hold")

    def test_within_budget_allowed(self):
        for mode in ("multi", "separate"):
            with self.subTest(mode=mode):
                code, out, err, _ = self.run_mode(mode, 2, 8, seconds=1)
                self.assertEqual(code, 0, err)
                self.assertEqual(json.loads(out)["held"], 16)

    def test_threads_ending_during_shutdown_no_false_positive(self):
        for i in range(5):
            with self.subTest(run=i):
                code, out, err, _ = self.run_mode("shutdown", 8, 0)   # RLIMIT_AS bounds thread stacks
                self.assertEqual(code, 0, err)
                self.assertTrue(json.loads(out)["ok"])


RUNNER_TEST = THREADS + r'''
import json, tempfile, unittest

class T(unittest.TestCase):
    def test_hold(self):
        print(json.dumps(threads("MODE", tempfile.gettempdir(), COUNT, MIB, 20)))
'''


@needs_sandbox
class F1LiveRunnerTest(unittest.TestCase):
    """The same through the sandboxed test runner, including two workers
    caught and cleaned up at the same time."""

    def project(self):
        base = tempfile.mkdtemp(prefix="xxagi-f1run-")
        self.addCleanup(_remove_tree, base)
        proj = os.path.join(base, "proj")
        os.makedirs(os.path.join(proj, "tests"))
        open(os.path.join(proj, "tests", "__init__.py"), "w").close()
        return proj

    def run_mode(self, mode, count=5, mib=60, proj=None):
        proj = proj or self.project()
        with open(os.path.join(proj, "tests", "test_hold.py"), "w") as fh:
            fh.write(RUNNER_TEST.replace("MODE", mode).replace("COUNT", str(count))
                     .replace("MIB", str(mib)))
        start = time.monotonic()
        rep = run_tests({"workspace": proj, "start_dir": "tests", "timeout": 60},
                        TestPolicy((proj,)))
        return rep, time.monotonic() - start

    def assert_caught(self, rep, elapsed, mode):
        self.assertEqual(rep.status, "resource_limit", f"{mode}: {rep.to_json()}")
        self.assertIn("write limit exceeded", rep.message)
        self.assertEqual(rep.cleanup, "removed")
        self.assertLess(elapsed, 15, mode)

    def test_caught(self):
        for mode in ("exitmain-fd", "exitmain-map", "multi-exitmain", "separate-exitmain"):
            with self.subTest(mode=mode):
                count, mib = (6, 50) if mode.startswith("multi") else (5, 60)
                rep, elapsed = self.run_mode(mode, count, mib)
                self.assert_caught(rep, elapsed, mode)

    def test_simultaneous_termination_and_cleanup(self):
        results = {}

        def one(name, mode):
            results[name] = self.run_mode(mode)
        ts = [threading.Thread(target=one, args=(n, m))
              for n, m in (("a", "exitmain-fd"), ("b", "separate-exitmain"))]
        for t in ts:
            t.start()
        for t in ts:
            t.join(120)
        self.assertEqual(sorted(results), ["a", "b"])
        for name, (rep, elapsed) in results.items():
            with self.subTest(worker=name):
                self.assert_caught(rep, elapsed, name)


if __name__ == "__main__":
    unittest.main()
