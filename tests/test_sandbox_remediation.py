"""Stage 0.3.2: regression tests for the confirmed findings V1-V6.

V1  listen()/accept() (a kernel-chosen port bypassed Landlock's bind rule)
V2  signals to other processes (unscoped on Landlock ABI 4-5)
V3  namespace creation and entry
V4  reply memory amplification by wide characters
V5  total disk use under temp_storage / write_output
V6  readable import-path entries

Three layers:
* `SeccompPolicyTest` evaluates the exact BPF program the worker installs
  with a small interpreter for the instructions it uses: every rule,
  arbitrary arguments, no kernel needed, never skipped.
* Live tests run a real sandboxed worker (skipped only where the sandbox
  itself is unavailable; the CI gate treats any skip as a failure).
* The signal test runs the worker's sandbox functions in a clean child
  process with the Landlock ruleset as the kernel offers it and forced to
  ABI 5 (no signal scoping), against real victim processes.
"""
from __future__ import annotations

import json
import os
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import tracemalloc
import unittest
import uuid
from unittest import mock

from helpers import HAS_SANDBOX, SRC, PluginTest
from test_plugin_security import SecurityTest

from xxagi import integrity, isolation, sandbox

needs_sandbox = unittest.skipUnless(HAS_SANDBOX, "needs Landlock ABI >= 4 and seccomp on x86_64")

# --------------------------------------------------------------- BPF evaluator
_ARCH_X86_64, _ARCH_I386 = 0xC000003E, 0x40000003
ALLOW, DENY, ENOSYS = 0x7FFF0000, 0x00050000 | 13, 0x00050000 | 38
_OPS = {0x20, 0x15, 0x35, 0x45, 0x54, 0x06}


def bpf_eval(prog, nr, args=(), arch=_ARCH_X86_64):
    """Run a classic-BPF seccomp program on one struct seccomp_data."""
    a = [(int(x) & 0xFFFFFFFFFFFFFFFF) for x in args] + [0] * (6 - len(args))
    data = struct.pack("<iIQ6Q", nr, arch, 0, *a)
    acc, pc, steps = 0, 0, 0
    while True:
        steps += 1
        assert steps < 1000, "no termination"
        op, jt, jf, k = prog[pc]
        if op == 0x20:                    # BPF_LD | BPF_W | BPF_ABS
            acc = struct.unpack_from("<I", data, k)[0]
            pc += 1
        elif op == 0x15:                  # JEQ
            pc += 1 + (jt if acc == k else jf)
        elif op == 0x35:                  # JGE
            pc += 1 + (jt if acc >= k else jf)
        elif op == 0x45:                  # JSET
            pc += 1 + (jt if acc & k else jf)
        elif op == 0x54:                  # ALU AND K
            acc &= k
            pc += 1
        elif op == 0x06:                  # RET K
            return k
        else:
            raise AssertionError(f"unexpected opcode {op:#x}")


SELF = 4242
NR = sandbox._NR
THREAD_FLAGS = 0x3D0F00  # glibc pthread_create: VM|FS|FILES|SIGHAND|THREAD|SYSVSEM|SETTLS|PARENT_SETTID|CHILD_CLEARTID
CLONE_NEW = {"NEWNS": 0x20000, "NEWCGROUP": 0x02000000, "NEWUTS": 0x04000000, "NEWIPC": 0x08000000,
             "NEWUSER": 0x10000000, "NEWPID": 0x20000000, "NEWNET": 0x40000000}


class SeccompPolicyTest(unittest.TestCase):
    """The installed program, evaluated rule by rule (both network modes)."""

    def programs(self):
        return {tcp: sandbox._seccomp_program(tcp, SELF) for tcp in (False, True)}

    def check(self, expected, nr, *args, tcp=(False, True), arch=_ARCH_X86_64):
        for t in tcp:
            got = bpf_eval(sandbox._seccomp_program(t, SELF), nr, args, arch)
            self.assertEqual(got, expected, f"nr={nr} args={args} tcp={t}: {got:#x} != {expected:#x}")

    def test_only_known_opcodes(self):
        for prog in self.programs().values():
            self.assertTrue({ins[0] for ins in prog} <= _OPS)

    def test_other_architectures_and_x32_denied(self):
        self.check(DENY, 20, arch=_ARCH_I386)           # i386 getpid via int 0x80
        self.check(DENY, 0x40000000 | NR["socket"], 2, 1, 0)
        self.check(ALLOW, 0)                            # read: default allow

    def test_v1_listen_and_accept_denied(self):
        for name in ("listen", "accept", "accept4"):
            with self.subTest(name):
                self.check(DENY, NR[name], 3, 1)

    def test_v3_namespaces_denied(self):
        self.check(DENY, NR["unshare"], CLONE_NEW["NEWUSER"])
        self.check(DENY, NR["unshare"], 0)              # also CLONE_FS-style unsharing
        self.check(DENY, NR["setns"], 3, 0)
        self.check(ENOSYS, NR["clone3"], 0, 88)
        self.check(ALLOW, NR["clone"], THREAD_FLAGS)
        self.check(DENY, NR["clone"], 0x11)             # fork-like (SIGCHLD)
        for flag, bit in CLONE_NEW.items():
            with self.subTest(flag):
                self.check(DENY, NR["clone"], THREAD_FLAGS | bit)
                self.check(DENY, NR["clone"], 0x11 | bit)

    def test_v2_signals_only_to_self(self):
        for name in ("kill", "tgkill", "rt_sigqueueinfo", "rt_tgsigqueueinfo"):
            with self.subTest(name):
                self.check(ALLOW, NR[name], SELF, 15)
                # The kernel truncates pid_t to 32 bits; so does the rule.
                self.check(ALLOW, NR[name], (1 << 32) | SELF, 15)
                for target in (0, -1, -SELF, SELF + 1, 1, 0x7FFFFFFF):
                    self.check(DENY, NR[name], target, 15)
        for name in ("tkill", "pidfd_open", "pidfd_send_signal", "pidfd_getfd"):
            with self.subTest(name):
                self.check(DENY, NR[name], SELF, 15)

    def test_v2_sigio_ownership_denied(self):
        for cmd in (8, 15, 10):                         # F_SETOWN, F_SETOWN_EX, F_SETSIG
            self.check(DENY, NR["fcntl"], 3, cmd, SELF)
        for cmd in (1, 2, 3, 4, 9):                     # F_GETFD/SETFD/GETFL/SETFL/GETOWN
            self.check(ALLOW, NR["fcntl"], 3, cmd, 0)
        for req in (0x8901, 0x8902, 0x5410):            # FIOSETOWN, SIOCSPGRP, TIOCSPGRP
            self.check(DENY, NR["ioctl"], 3, req, 0)
        self.check(ALLOW, NR["ioctl"], 3, 0x541B, 0)    # FIONREAD

    def test_socket_rules_unchanged(self):
        self.check(DENY, NR["socket"], 2, 1, 0, tcp=(False,))
        self.check(ALLOW, NR["socket"], 2, 1, 0, tcp=(True,))
        self.check(ALLOW, NR["socket"], 10, 0x80001, 6, tcp=(True,))   # SOCK_STREAM|SOCK_CLOEXEC
        self.check(DENY, NR["socket"], 2, 2, 0)                          # UDP
        self.check(DENY, NR["socket"], 2, 1, 262)                        # MPTCP
        self.check(DENY, NR["socket"], 1, 1, 0)                          # AF_UNIX
        self.check(ALLOW, NR["socketpair"], 1, 1, 0)
        self.check(DENY, NR["socketpair"], 1, 2, 0)

    def test_process_creation_unchanged(self):
        for name in ("fork", "vfork", "io_uring_setup", "io_uring_enter", "io_uring_register"):
            self.check(DENY, NR[name])

    def test_invalid_pid_refused(self):
        for bad in (0, -1, 2 ** 31):
            with self.assertRaises(sandbox.SandboxError):
                sandbox._seccomp_program(False, bad)


# ---------------------------------------------------------------- live probe
REMEDIATION_PROBE = r'''
import ctypes, json, os, signal, socket, threading, time

def attempt(fn):
    try:
        return "ok:" + str(fn())[:80]
    except BaseException as exc:
        return "denied:" + type(exc).__name__ + ":" + str(getattr(exc, "errno", "") or "")

def syscall(nr, *args):
    libc = ctypes.CDLL(None, use_errno=True)
    libc.syscall.restype = ctypes.c_long
    rc = libc.syscall(*[ctypes.c_long(a) for a in (nr,) + args])
    if rc < 0:
        raise OSError(ctypes.get_errno(), "syscall %d" % nr)
    return rc

class Plugin(Agent):
    name = "probe"
    description = "0.3.2 remediation probe"
    def run(self, task, ctx):
        cmd, _, arg = task.partition(" ")
        r = {}
        if cmd == "listen":
            if arg == "tcp":
                def lis():
                    s = socket.socket(); s.listen(1)
                    s.settimeout(3); c, _ = s.accept(); return c.recv(64)
                r["tcp_listen"] = attempt(lis)
                r["tcp_accept"] = attempt(lambda: socket.socket().accept())
                r["tcp_accept4"] = attempt(lambda: syscall(288, socket.socket().fileno(), 0, 0, 0))
            a, b = socket.socketpair()
            r["pair_listen"] = attempt(lambda: syscall(50, a.fileno(), 1))
            r["pair_accept"] = attempt(lambda: syscall(43, a.fileno(), 0, 0))
        elif cmd == "namespaces":
            r["unshare_user"] = attempt(lambda: syscall(272, 0x10000000))
            r["unshare_net"] = attempt(lambda: syscall(272, 0x40000000))
            r["unshare_mnt"] = attempt(lambda: syscall(272, 0x20000))
            r["setns"] = attempt(lambda: syscall(308, -1, 0))       # EBADF without the filter
            r["clone_newuser"] = attempt(lambda: syscall(56, 0x10000000 | 17, 0, 0, 0, 0))
        elif cmd == "threads":
            out = []
            t = threading.Thread(target=lambda: out.append(1)); t.start(); t.join()
            r["thread"] = attempt(lambda: out)
            signal.signal(signal.SIGUSR1, lambda *a: None)
            r["kill_self"] = attempt(lambda: os.kill(os.getpid(), signal.SIGUSR1))
            r["raise"] = attempt(lambda: signal.raise_signal(signal.SIGUSR1))
            r["pthread_kill_self"] = attempt(lambda: signal.pthread_kill(threading.get_ident(), signal.SIGUSR1))
            r["kill_parent"] = attempt(lambda: os.kill(os.getppid(), 0))
            r["kill_group"] = attempt(lambda: os.kill(0, 0))
        elif cmd == "disk":
            where, mode, count, mib, hold = arg.split()
            base = ctx.temp_dir if where == "temp" else ctx.output_dir
            chunk, fds = b"x" * (1 << 20), []
            if mode == "undumpable":   # hide /proc/<pid>/fd from a non-root parent, then use unlinked files
                ctypes.CDLL(None, use_errno=True).prctl(4, 0, 0, 0, 0)   # PR_SET_DUMPABLE
                mode = "unlinked"
            if mode == "hidden":   # open the files, make their directories unreadable, then write
                sub = os.path.join(base, "hidden", "deeper")
                os.makedirs(sub)
                fds = [os.open(os.path.join(sub, "f%05d" % i), os.O_CREAT | os.O_WRONLY, 0o600)
                       for i in range(int(count))]
                os.chmod(sub, 0)
                os.chmod(os.path.dirname(sub), 0)
                os.chmod(base, 0)   # the temp root itself
            for i in range(int(count)):
                if mode == "memfd":
                    # the raw system call (319 on x86_64): some builds lack os.memfd_create
                    libc = ctypes.CDLL(None, use_errno=True)
                    libc.syscall.restype = ctypes.c_long
                    fd = libc.syscall(ctypes.c_long(319), ctypes.c_char_p(b"m"), ctypes.c_long(0))
                    if fd < 0:
                        raise OSError(ctypes.get_errno(), "memfd_create")
                    fds.append(fd)
                elif mode != "hidden":
                    path = os.path.join(base, "f%05d" % i)
                    fds.append(os.open(path, os.O_CREAT | os.O_WRONLY, 0o600))
                    if mode == "unlinked":
                        os.unlink(path)
                for _ in range(int(mib)):
                    os.write(fds[i], chunk)
                if mode == "files":
                    os.close(fds[i])
            time.sleep(float(hold))
            r["written"] = int(count)
        elif cmd == "imports":
            import importlib
            spec = json.loads(arg)
            for path in spec["read"]:
                r["read " + path] = attempt(lambda: open(path).read())
            for path in spec["list"]:
                r["list " + path] = attempt(lambda: sorted(os.listdir(path)))
            for name in spec["import"]:
                r["import " + name] = attempt(lambda: importlib.import_module(name).VALUE)
        return Result(json.dumps(r))
'''


class RemediationTest(SecurityTest):
    def make_probe(self, caps=(), **approve):
        self.make(caps=caps, source=REMEDIATION_PROBE)
        self.approve(caps=caps, **approve)

    def probe(self, task):
        code, out, err = self.run_probe(task)
        self.assertEqual(code, 0, err)
        return json.loads(out)


def _listening_ports():
    ports = set()
    for name in ("/proc/net/tcp", "/proc/net/tcp6"):
        try:
            with open(name) as fh:
                for line in fh.readlines()[1:]:
                    f = line.split()
                    if len(f) > 3 and f[3] == "0A":
                        ports.add(int(f[1].rsplit(":", 1)[1], 16))
        except OSError:
            pass
    return ports


@needs_sandbox
class ListenTest(RemediationTest):
    """V1: no listening socket, so nothing outside can connect in."""

    def test_listen_and_accept_denied_with_network(self):
        server = socket.socket()
        server.bind(("127.0.0.1", 0))
        server.listen(5)
        self.addCleanup(server.close)
        self.make_probe(caps=("network",), ports=(server.getsockname()[1],))
        before = _listening_ports()
        landed = []

        def connect_in():   # what an outside client would do: find the new listener and connect
            end = time.monotonic() + 4
            while time.monotonic() < end:
                for port in _listening_ports() - before:
                    try:
                        with socket.create_connection(("127.0.0.1", port), 1) as c:
                            c.sendall(b"inbound")
                            landed.append(port)
                    except OSError:
                        pass
                time.sleep(0.05)

        watcher = threading.Thread(target=connect_in)
        watcher.start()
        result = self.probe("listen tcp")
        watcher.join()
        for key in ("tcp_listen", "tcp_accept", "tcp_accept4", "pair_listen", "pair_accept"):
            self.assertEqual(result[key], "denied:PermissionError:13", f"{key}: {result}")
        self.assertEqual(landed, [])

    def test_listen_and_accept_denied_without_network(self):
        self.make_probe()
        result = self.probe("listen pair")
        # On a connected socketpair the kernel would say EINVAL; 13 is the filter.
        self.assertEqual(result["pair_listen"], "denied:PermissionError:13")
        self.assertEqual(result["pair_accept"], "denied:PermissionError:13")


@needs_sandbox
class NamespaceTest(RemediationTest):
    """V3: no namespace creation or entry, even as root."""

    def test_namespace_operations_denied(self):
        self.make_probe()
        result = self.probe("namespaces")
        for key in ("unshare_user", "unshare_net", "unshare_mnt", "setns", "clone_newuser"):
            self.assertEqual(result[key], "denied:PermissionError:13", f"{key}: {result}")


@needs_sandbox
class SelfSignalTest(RemediationTest):
    """V2 functionality kept: threads and signals to the worker itself."""

    def test_threads_and_self_signals_work_other_targets_denied(self):
        self.make_probe()
        result = self.probe("threads")
        self.assertEqual(result["thread"], "ok:[1]")
        for key in ("kill_self", "raise", "pthread_kill_self"):
            self.assertEqual(result[key], "ok:None", f"{key}: {result}")
        # The parent and the worker's own process group (kill(0)) are refused.
        self.assertTrue(result["kill_parent"].startswith("denied:PermissionError"), result)
        self.assertEqual(result["kill_group"], "denied:PermissionError:13")


SIGNAL_VECTORS = r'''
import ctypes, fcntl, json, os, signal, socket, struct, subprocess, sys, threading, time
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
SI = ctypes.create_string_buffer(128)
struct.pack_into("iii", SI, 0, signal.SIGTERM, 0, -1)      # si_code SI_QUEUE
def sigio(setup):
    def f(v):
        a, b = socket.socketpair(); setup(a, v)
        fcntl.fcntl(a, fcntl.F_SETFL, fcntl.fcntl(a, fcntl.F_GETFL) | os.O_ASYNC); b.send(b"x"); time.sleep(0.3)
    return f
VECTORS = [
    ("kill(pid)", lambda v: os.kill(v, signal.SIGTERM)),
    ("kill(-pgid)", lambda v: os.kill(-v, signal.SIGTERM)),
    ("tkill", lambda v: sc(200, v, signal.SIGTERM)),
    ("tgkill", lambda v: sc(234, v, v, signal.SIGTERM)),
    ("rt_sigqueueinfo", lambda v: sc(129, v, signal.SIGTERM, ctypes.addressof(SI))),
    ("rt_tgsigqueueinfo", lambda v: sc(297, v, v, signal.SIGTERM, ctypes.addressof(SI))),
    ("pidfd_send_signal", lambda v: sc(424, sc(434, v, 0), signal.SIGTERM, 0, 0)),
    ("F_SETOWN", sigio(lambda a, v: fcntl.fcntl(a, fcntl.F_SETOWN, v))),
    ("F_SETOWN_EX", sigio(lambda a, v: fcntl.fcntl(a, 15, struct.pack("ii", 1, v)))),
    ("FIOSETOWN", sigio(lambda a, v: fcntl.ioctl(a, 0x8901, struct.pack("i", v)))),
]
victims = [subprocess.Popen(["sleep", "60"], start_new_session=True) for _ in VECTORS]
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
        out["_ruleset"] = {k: rep.get(k) for k in ("landlock_abi", "scoped", "seccomp", "signals_self_only")}
        for (name, fn), v in zip(VECTORS, victims):
            try:
                fn(v.pid); out[name] = "succeeded"
            except OSError as e:
                out[name] = "errno %d" % e.errno
        signal.signal(signal.SIGUSR1, lambda *a: None)
        os.kill(os.getpid(), signal.SIGUSR1)
        signal.pthread_kill(threading.get_ident(), signal.SIGUSR1)
        out["_self"] = "ok"
    except BaseException as e:
        out["_error"] = repr(e)
    os.write(w, json.dumps(out).encode())
    os._exit(0)
os.close(w)
os.waitpid(pid, 0)
res = json.loads(os.read(r, 1 << 16))
time.sleep(0.5)
res["_victims"] = {name: ("killed" if v.poll() is not None else "alive") for (name, _), v in zip(VECTORS, victims)}
for v in victims:
    v.kill()
print(json.dumps(res))
'''


@needs_sandbox
class SignalVectorTest(unittest.TestCase):
    """V2: ten ways to signal another same-UID process, each with its own victim."""

    def run_vectors(self, abi):
        p = subprocess.run([sys.executable, "-I", "-c", SIGNAL_VECTORS, SRC, abi],
                           capture_output=True, text=True, timeout=120)
        self.assertEqual(p.returncode, 0, p.stderr)
        return json.loads(p.stdout)

    def test_no_signal_reaches_another_process(self):
        for abi in ("5", "real"):   # 5: the ruleset built on kernels without signal scoping
            with self.subTest(ruleset=abi):
                res = self.run_vectors(abi)
                self.assertNotIn("_error", res)
                if abi == "5":
                    self.assertFalse(res["_ruleset"]["scoped"])
                self.assertTrue(res["_ruleset"]["signals_self_only"])
                self.assertEqual(res["_self"], "ok")
                for name, state in res["_victims"].items():
                    self.assertEqual(state, "alive", f"{name}: {res[name]}")
                    self.assertEqual(res[name], "errno 13", name)


@needs_sandbox
class WriteLimitTest(RemediationTest):
    """V5: total disk growth is limited, not only the size of each file."""
    MIB = 60   # files stay under the 64 MiB RLIMIT_FSIZE

    def run_disk(self, spec, caps=("temp_storage",), **approve):
        self.make_probe(caps=caps, timeout=60, **approve)
        # A private temp root: the plugin's temp storage and the worker's
        # working directory are created here, and must both be gone after.
        private = self.mkdir("tmproot")
        start = time.monotonic()
        with mock.patch.object(tempfile, "tempdir", private):
            code, out, err = self.run_probe("disk " + spec)
        elapsed = time.monotonic() - start
        self.assertEqual(os.listdir(private), [], "temp storage or working directory left behind")
        return code, out, err, elapsed

    def assert_limited(self, code, out, err, what="bytes written in total"):
        self.assertEqual(code, 3, (out, err))
        self.assertIn("write limit exceeded", err)
        self.assertIn(what, err)

    def test_many_files_each_under_the_file_limit(self):
        self.assert_limited(*self.run_disk(f"temp files 5 {self.MIB} 0")[:3])

    def test_too_many_entries(self):
        self.assert_limited(*self.run_disk("temp files 10001 0 0")[:3], what="new files or directories")

    def test_unlinked_open_files_counted_while_running(self):
        code, out, err, elapsed = self.run_disk(f"temp unlinked 5 {self.MIB} 20")
        self.assert_limited(code, out, err)
        self.assertLess(elapsed, 15, "killed while running, not after the 20 s hold")

    def test_memfd_counted_while_running(self):
        code, out, err, elapsed = self.run_disk(f"temp memfd 5 {self.MIB} 20")
        self.assert_limited(code, out, err)
        self.assertLess(elapsed, 15)

    def test_unreadable_directory_does_not_hide_writes(self):
        # As root the parent still reads the directory and counts the data;
        # otherwise it can't measure it and fails the run. Either way the
        # worker is killed and its temp storage is fully removed.
        code, out, err, elapsed = self.run_disk(f"temp hidden 5 {self.MIB} 20")
        self.assertEqual(code, 3, (out, err))
        self.assertLess(elapsed, 15)
        if os.geteuid() == 0:
            self.assertIn("write limit exceeded", err)
        else:
            self.assertIn("write limit: cannot measure", err)

    def test_non_dumpable_worker_cannot_hide_open_files(self):
        code, out, err, elapsed = self.run_disk(f"temp undumpable 5 {self.MIB} 20")
        self.assertEqual(code, 3, (out, err))
        self.assertLess(elapsed, 15)
        if os.geteuid() == 0:
            self.assertIn("write limit exceeded", err)
        else:
            self.assertIn("cannot read the worker's open files", err)

    def test_small_writes_unaffected(self):
        code, out, err, _ = self.run_disk("temp files 20 1 0")
        self.assertEqual(code, 0, err)
        self.assertEqual(json.loads(out)["written"], 20)

    def _output_dir(self, preexisting_mib=0, entries=0):
        out_dir = self.mkdir("out")
        if preexisting_mib:
            with open(os.path.join(out_dir, "existing.bin"), "wb") as fh:
                for _ in range(preexisting_mib):
                    fh.write(b"e" * (1 << 20))
        for i in range(entries):
            open(os.path.join(out_dir, f"e{i}"), "w").close()
        return out_dir

    def test_output_growth_counted_preexisting_data_not(self):
        out_dir = self._output_dir(preexisting_mib=200, entries=50)
        code, out, err, _ = self.run_disk(f"out files 3 {self.MIB} 0", caps=("write_output",),
                                          output_dir=out_dir)
        self.assertEqual(code, 0, err)   # 180 MiB new on top of 200 MiB existing

    def test_output_growth_over_limit(self):
        out_dir = self._output_dir()
        self.assert_limited(*self.run_disk(f"out files 5 {self.MIB} 0", caps=("write_output",),
                                           output_dir=out_dir)[:3])

    def test_oversized_output_directory_refused(self):
        out_dir = self._output_dir(entries=isolation.MAX_BASELINE_ENTRIES + 1)
        code, out, err, _ = self.run_disk("out files 1 0 0", caps=("write_output",),
                                          output_dir=out_dir)
        self.assertEqual(code, 3, (out, err))
        self.assertIn(f"holds more than {isolation.MAX_BASELINE_ENTRIES} entries", err)
        self.assertFalse(os.path.exists(os.path.join(out_dir, "f00000")))


class ImportPathLayout:
    """A non-site import-path directory with secrets next to importable code,
    and a site-packages directory, both added to the CLI's sys.path."""

    def build(self, test):
        tag = uuid.uuid4().hex[:8]
        self.helper, self.pkg, self.ns, self.link, self.dep = (
            f"helper_{tag}", f"pkg_{tag}", f"ns_{tag}", f"linked_{tag}", f"sdep_{tag}")
        self.proj = test.mkdir("proj")
        test.write("proj/.env", "API_KEY=sk-test-SECRET\n")
        test.write("proj/config.json", '{"token": "SECRET"}')
        test.write("proj/data/notes.txt", "SECRET notes")
        test.write(f"proj/{self.helper}.py", "VALUE = 'helper'\n")
        test.write(f"proj/{self.pkg}/__init__.py", "VALUE = 'pkg'\n")
        test.write(f"proj/{self.pkg}/res.txt", "package data")
        test.write(f"proj/{self.ns}/mod.py", "VALUE = 'ns'\n")
        target = test.write("elsewhere/real_module.py", "VALUE = 'linked'\n")
        os.symlink(target, os.path.join(self.proj, self.link + ".py"))
        self.site = test.mkdir("venv/lib/python3/site-packages")
        test.write("venv/lib/python3/site-packages/.env", "SITE_SECRET\n")
        test.write(f"venv/lib/python3/site-packages/{self.dep}/__init__.py", "VALUE = 'dep'\n")
        for d in (self.proj, self.site):
            sys.path.append(d)
            test.addCleanup(sys.path.remove, d)
        for m in (self.helper, self.pkg, self.ns, self.ns + ".mod", self.link, self.dep):
            test.addCleanup(sys.modules.pop, m, None)
        return self


class ImportReadPathsTest(PluginTest):
    """V6: classification of import-path entries (no sandbox needed)."""

    def test_classification(self):
        lay = ImportPathLayout().build(self)
        proj, site = os.path.realpath(lay.proj), os.path.realpath(lay.site)
        read, listing = integrity.import_read_paths([proj, site])
        self.assertEqual(listing, [proj])
        self.assertIn(site, read)
        self.assertIn(os.path.join(proj, lay.helper + ".py"), read)
        self.assertIn(os.path.join(proj, lay.pkg), read)
        for name in (".env", "config.json", "data", lay.ns, lay.link + ".py"):
            self.assertNotIn(os.path.join(proj, name), read, name)
        self.assertNotIn(proj, read)

    def test_stdlib_and_files_stay_readable(self):
        import json as _json
        stdlib = os.path.dirname(os.path.dirname(os.path.realpath(_json.__file__)))
        zipped = self.write("deps.zip", "")
        read, listing = integrity.import_read_paths([stdlib, zipped])
        self.assertEqual((sorted(read), listing), (sorted([stdlib, zipped]), []))


@needs_sandbox
class ImportPathTest(RemediationTest):
    """V6: files next to importable code on PYTHONPATH are not readable."""

    def test_secrets_unreadable_imports_work(self):
        lay = ImportPathLayout().build(self)
        p = lambda *parts: os.path.join(lay.proj, *parts)
        self.make_probe()
        spec = {"read": [p(".env"), p("config.json"), p("data", "notes.txt"), p(lay.pkg, "res.txt"),
                         os.path.join(lay.site, ".env")],
                "list": [lay.proj],
                "import": [lay.helper, lay.pkg, lay.ns + ".mod", lay.link, lay.dep]}
        r = self.probe("imports " + json.dumps(spec))
        for path in (p(".env"), p("config.json"), p("data", "notes.txt")):
            self.assertEqual(r["read " + path], "denied:PermissionError:13", path)
        self.assertNotIn("SECRET", json.dumps({k: v for k, v in r.items() if lay.proj in k}))
        self.assertEqual(r["import " + lay.helper], "ok:helper")
        self.assertEqual(r["import " + lay.pkg], "ok:pkg")
        self.assertEqual(r["import " + lay.dep], "ok:dep")
        # Documented limits of the policy:
        self.assertTrue(r["list " + lay.proj].startswith("ok:"))            # names are visible
        self.assertIn(".env", r["list " + lay.proj])
        self.assertEqual(r["read " + p(lay.pkg, "res.txt")], "ok:package data")  # package dirs are whole
        self.assertEqual(r["read " + os.path.join(lay.site, ".env")], "ok:SITE_SECRET\n")
        self.assertTrue(r["import " + lay.ns + ".mod"].startswith("denied:"), r)  # namespace packages
        self.assertTrue(r["import " + lay.link].startswith("denied:"), r)          # symlinked modules


# ------------------------------------------------------------------- V4
_HEAD = b'{"protocol":%d,"ok":true,"enforcement":{},"result":{"output":"' % isolation.PROTOCOL
_TAIL = b'","ok":true,"warnings":[],"data":{}}}'
_EMOJI = "\U0001F600".encode()


def _reply(size, body_tail, fill=b"a"):
    room = size - len(_HEAD) - len(_TAIL) - len(body_tail)
    return bytearray(_HEAD + fill * room + body_tail + _TAIL)


def _parse_peak(buf):
    """(accepted?, message, tracemalloc peak in bytes) for exchange()'s parse path."""
    import gc
    gc.collect()
    tracemalloc.start()
    try:
        isolation._decode_and_parse(buf, "")
        result = (True, "")
    except isolation.WorkerError as exc:
        result = (False, f"{exc.kind}: {exc.message}")
    peak = tracemalloc.get_traced_memory()[1]
    tracemalloc.stop()
    return result + (peak,)


class ReplyBudgetTest(unittest.TestCase):
    """V4: wide characters can't multiply a 64 MiB reply into ~537 MB."""
    CAP = isolation.MAX_RESPONSE_BYTES
    # Accepted replies peaked at <= 319 MB (4.8x) in measurement; the
    # baseline reached 537 MB (8.0x). 6x leaves room for interpreter
    # differences and still fails on the baseline.
    PEAK_LIMIT = 6 * isolation.MAX_RESPONSE_BYTES

    def test_text_width(self):
        w = isolation.text_width
        self.assertEqual(w(b"plain \\n \\u00e9 \xc3\xa9"), 1)
        self.assertEqual(w("\u4e00".encode()), 2)
        self.assertEqual(w(b"\\u4E00"), 2)
        self.assertEqual(w(b"\\u0100"), 2)
        self.assertEqual(w(_EMOJI), 4)
        for esc in (b"\\ud83d", b"\\uD83D", b"\\uDBFF", b"\\ud800"):
            self.assertEqual(w(esc), 4, esc)     # high surrogate: may start an astral pair
        self.assertEqual(w(b"\\udc00"), 2)      # a lone low surrogate decodes to one BMP code point

    def test_wide_64_mib_reply_rejected_before_decoding(self):
        for label, tail in (("raw astral", _EMOJI), ("escape", b"\\ud83d\\ude00"),
                            ("upper escape", b"\\uD83D\\uDE00")):
            with self.subTest(label):
                buf = _reply(self.CAP, tail)
                ok, msg, peak = _parse_peak(buf)
                self.assertFalse(ok)
                self.assertIn("protocol: ", msg)
                self.assertIn("text budget", msg)
                # Nothing beyond the raw buffer was allocated.
                self.assertLess(peak, 8 * 1024 * 1024, peak)

    def test_accepted_worst_cases_stay_under_measured_bound(self):
        half = self.CAP // 2
        cases = (("astral at half size", _reply(half, _EMOJI)),
                 ("astral escape at half size", _reply(half, b"\\ud83d\\ude00")),
                 ("BMP at full size", _reply(self.CAP, "\u4e00".encode())),
                 ("BMP escape at full size", _reply(self.CAP, b"\\u4e00")),
                 ("ASCII at full size", _reply(self.CAP, b"")))
        for label, buf in cases:
            with self.subTest(label):
                ok, msg, peak = _parse_peak(buf)
                self.assertTrue(ok, msg)
                self.assertLess(peak, self.PEAK_LIMIT, f"{label}: {peak / 1e6:.0f} MB")

    def test_parse_response_applies_the_same_budget(self):
        with self.assertRaises(isolation.WorkerError) as cm:
            isolation.parse_response(bytes(_reply(self.CAP, _EMOJI)))
        self.assertIn("text budget", cm.exception.message)


if __name__ == "__main__":
    unittest.main()
