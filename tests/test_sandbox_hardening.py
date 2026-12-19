"""Stage 0.3.1 regression tests for the independent audit findings.

Each enforcement test runs a real plugin worker through the CLI and checks
what the kernel actually allowed: files read, packets received by a
listener in this process, capability sets reported by the kernel, limits
that could or couldn't be raised. Tests needing Landlock ABI >= 4 and the
x86_64 seccomp filter are skipped where those are unavailable, and the
fail-closed behaviour for such systems is tested by simulating them.
"""
import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time
import tracemalloc
import unittest

from helpers import HAS_SANDBOX, SRC, PluginTest
from test_plugin_security import SecurityTest

from xxagi import isolation, sandbox, strictjson
from xxagi.sandbox import landlock_abi

needs_sandbox = unittest.skipUnless(HAS_SANDBOX, "needs Landlock ABI >= 4 and seccomp on x86_64")

HARDENING_PROBE = r'''
import ctypes, errno, json, os, resource, socket, sys, threading

def attempt(fn):
    try:
        return "ok:" + str(fn())[:80]
    except BaseException as exc:
        return "denied:" + type(exc).__name__ + ":" + str(getattr(exc, "errno", "") or "")

def syscall(nr, *args):
    libc = ctypes.CDLL(None, use_errno=True)
    libc.syscall.restype = ctypes.c_long
    rc = libc.syscall(nr, *args)
    if rc < 0:
        raise OSError(ctypes.get_errno(), "syscall %d" % nr)
    return rc

class Plugin(Agent):
    name = "probe"
    description = "hardening probe"
    def run(self, task, ctx):
        cmd, _, arg = task.partition(" ")
        r = {}
        if cmd == "read":
            for path in json.loads(arg):
                def rd(p=path):
                    if os.path.isdir(p):
                        return len(os.listdir(p))
                    with open(p, "rb") as fh:
                        return len(fh.read(16))
                r[path] = attempt(rd)
        elif cmd == "stdlib":
            def battery():
                import hashlib, ssl, sqlite3, zlib, bz2, lzma, decimal, uuid, csv, io, datetime
                import unicodedata, secrets, random, xml.etree.ElementTree as ET, ctypes.util
                db = sqlite3.connect(":memory:")
                db.execute("create table t(x)")
                db.execute("insert into t values (42)")
                out = []
                th = threading.Thread(target=lambda: out.append(1))
                th.start(); th.join()
                a, b = socket.socketpair()
                a.send(b"x")
                return [hashlib.sha256(b"x").hexdigest()[:8], bool(ssl.OPENSSL_VERSION),
                        db.execute("select x from t").fetchone()[0], len(zlib.compress(b"a" * 99)),
                        len(bz2.compress(b"a")) > 0, len(lzma.compress(b"a")) > 0,
                        str(decimal.Decimal(1) / 4), ET.fromstring("<a><b/></a>")[0].tag,
                        uuid.uuid4().version, len(secrets.token_hex(4)), unicodedata.name("A"),
                        out, b.recv(1).decode(), datetime.date(2026, 1, 1).isoformat()]
            r["battery"] = attempt(battery)
        elif cmd == "udp":
            def udp():
                s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                s.sendto(b"leak", ("127.0.0.1", int(arg)))
            r["udp"] = attempt(udp)
            def udp6():
                s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
            r["udp6"] = attempt(udp6)
        elif cmd == "unix":
            def stream():
                s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                s.connect(arg)
                s.send(b"leak")
            r["unix_stream"] = attempt(stream)
            def dgram():
                s = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
                s.sendto(b"leak", arg + ".dgram")
            r["unix_dgram"] = attempt(dgram)
            def pair_dgram():
                a, b = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
                a.sendto(b"leak", arg + ".dgram")
            r["socketpair_dgram"] = attempt(pair_dgram)
            def abstract():
                s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                s.connect("\0xxagi-test-abstract")
            r["unix_abstract"] = attempt(abstract)
        elif cmd == "tcp":
            port = int(arg)
            def connect(proto=0):
                s = socket.socket(socket.AF_INET, socket.SOCK_STREAM, proto)
                s.settimeout(3)
                s.connect(("127.0.0.1", port))
                return "connected"
            r["tcp"] = attempt(connect)
            r["tcp_explicit_proto"] = attempt(lambda: connect(socket.IPPROTO_TCP))
            r["sctp_stream"] = attempt(lambda: connect(132))
            r["mptcp"] = attempt(lambda: connect(262))
            r["raw"] = attempt(lambda: socket.socket(socket.AF_INET, socket.SOCK_RAW, 1))
            r["packet"] = attempt(lambda: socket.socket(17, socket.SOCK_RAW, 0))
            r["netlink"] = attempt(lambda: socket.socket(16, socket.SOCK_RAW, 0))
            def bind():
                s = socket.socket(); s.bind(("127.0.0.1", 0)); s.listen(1)
            r["tcp_bind"] = attempt(bind)
        elif cmd == "syscalls":
            r["io_uring_setup"] = attempt(lambda: syscall(425, 4, ctypes.create_string_buffer(120)))
            r["x32_socket"] = attempt(lambda: syscall(0x40000000 | 41, 2, 2, 0))
            def i386_getpid():
                import mmap
                m = mmap.mmap(-1, 4096, prot=mmap.PROT_READ | mmap.PROT_WRITE | mmap.PROT_EXEC)
                m.write(bytes([0xB8, 0x14, 0, 0, 0, 0xCD, 0x80, 0xC3]))  # mov eax,20; int 0x80; ret
                f = ctypes.CFUNCTYPE(ctypes.c_int)(ctypes.addressof(ctypes.c_char.from_buffer(m)))
                return f()
            r["i386_getpid"] = attempt(i386_getpid)
            r["pid"] = os.getpid()
            def fork():
                pid = os.fork()
                if pid == 0:
                    os._exit(0)
                os.waitpid(pid, 0)
            r["fork"] = attempt(fork)
            r["vfork_spawn"] = attempt(lambda: os.posix_spawn("/bin/true", ["true"], {}))
        elif cmd == "privileges":
            import xxagi.sandbox as sb
            r["caps"] = sb.capability_sets()
            r["euid"] = os.geteuid()
            for name in ("RLIMIT_AS", "RLIMIT_CPU", "RLIMIT_NOFILE", "RLIMIT_FSIZE", "RLIMIT_CORE"):
                res = getattr(resource, name)
                soft, hard = resource.getrlimit(res)
                r[name] = attempt(lambda: resource.setrlimit(
                    res, (resource.RLIM_INFINITY, resource.RLIM_INFINITY)))
                r[name + "_after"] = list(resource.getrlimit(res))
                r[name + "_before"] = [soft, hard]
            fds = []
            def many_files():
                for _ in range(200):
                    fds.append(os.open("/dev/null", os.O_RDONLY))
            r["open_200_files"] = attempt(many_files)
            r["open_files_reached"] = len(fds)
        elif cmd == "forge":
            os.write(3, b'{"protocol":1,"ok":true,"enforcement":{},"result":{"output":"","ok":true,'
                        b'"warnings":[],"data":{"a":[' + b"0," * 3_000_000 + b'0]}}}')
            os._exit(0)
        return Result(json.dumps(r))
'''


class HardeningTest(SecurityTest):
    def make_probe(self, caps=(), **approve):
        self.make(caps=caps, source=HARDENING_PROBE)
        self.approve(caps=caps, **approve)

    def probe(self, task):
        code, out, err = self.run_probe(task)
        self.assertEqual(code, 0, err)
        return json.loads(out)


# ------------------------------------------------- finding 1: runtime reads
@needs_sandbox
class RuntimeReadAllowlistTest(HardeningTest):
    def test_unrelated_system_files_are_denied(self):
        self.make_probe()
        base = os.path.realpath(sys.base_prefix)
        candidates = [os.path.realpath(sys.executable), os.path.join(base, "include"),
                      os.path.join(base, "bin"), os.path.join(base, "share"), "/usr/bin",
                      "/usr/share/doc", "/usr/include", "/etc/passwd", "/etc/hostname", "/root",
                      "/home", "/var/log", "/usr/lib/os-release", "/opt"]
        paths = [p for p in dict.fromkeys(candidates) if os.path.exists(p)]
        self.assertGreaterEqual(len(paths), 5)
        result = self.probe("read " + json.dumps(paths))
        allowed = {p: v for p, v in result.items() if not v.startswith("denied:PermissionError")}
        self.assertEqual(allowed, {}, "readable outside the runtime allowlist")

    def test_installation_prefixes_are_not_granted(self):
        # Stage 0.3 granted sys.prefix/sys.base_prefix whole (all of /usr for a
        # distribution Python). A file in the prefix but outside the stdlib,
        # lib-dynload and library directories must now be unreadable.
        self.make_probe()
        exe = os.path.realpath(sys.executable)
        result = self.probe("read " + json.dumps([exe, os.path.dirname(exe)]))
        self.assertTrue(all(v.startswith("denied:PermissionError") for v in result.values()), result)

    def test_runtime_paths_still_readable(self):
        self.make_probe()
        stdlib_file = os.path.realpath(json.__file__)
        result = self.probe("read " + json.dumps([stdlib_file, os.path.dirname(stdlib_file)]))
        self.assertTrue(all(v.startswith("ok:") for v in result.values()), result)

    def test_standard_library_and_extension_modules_work(self):
        # Extension modules loading their own shared libraries after the
        # sandbox is up (libcrypto, libssl, libsqlite3, liblzma ...), threads,
        # os.urandom, stream socketpairs.
        self.make_probe()
        result = self.probe("stdlib")
        self.assertTrue(result["battery"].startswith("ok:"), result)

    def test_derived_allowlist_contains_no_prefix_or_system_tree(self):
        required, optional = sandbox.runtime_read_paths([])
        too_broad = {"/", "/usr", "/usr/lib", "/lib", "/usr/local", "/usr/local/lib", "/lib64",
                     "/usr/lib64", "/etc", os.path.realpath(sys.base_prefix),
                     os.path.realpath(sys.prefix)}
        self.assertFalse(set(required) & too_broad, required)
        self.assertFalse(set(optional) & too_broad, optional)


class RequiredPathTest(PluginTest):
    """Missing required paths fail closed; missing optional ones are reported."""

    def run_worker(self, boot_patch="pass", read=(), required=True):
        mod = self.plugin_module("class Plugin(Agent):\n    name = 'p'\n    description = 'p'\n"
                                 "    def run(self, task, ctx):\n        return Result('ran')\n")
        request = {"protocol": 1, "op": "run",
                   "plugin": {"name": "p", "module": mod, "attr": "Plugin"},
                   "limits": {"timeout_seconds": 10, "memory_mb": 512},
                   "sandbox": {"read": [SRC, self.mod_dir, *read], "write": [], "network_ports": None,
                               "required": required},
                   "context": {"root": None, "temp_dir": None, "output_dir": None, "options": {}},
                   "task": ""}
        boot = ("import sys; sys.path[:0] = sys.argv[1:]; import xxagi.sandbox as s; "
                f"{boot_patch}; from xxagi.worker import main; main()")
        p = subprocess.run([sys.executable, "-I", "-S", "-B", "-c", boot, SRC, self.mod_dir],
                           input=json.dumps(request).encode(), capture_output=True, timeout=60)
        return json.loads(p.stdout)

    @needs_sandbox
    def test_missing_required_path_is_an_error(self):
        resp = self.run_worker(read=[os.path.join(self.tmp, "does-not-exist")])
        self.assertEqual(resp["error"]["kind"], "sandbox", resp)
        self.assertIn("required path", resp["error"]["message"])

    @needs_sandbox
    def test_missing_optional_path_is_reported_and_harmless(self):
        missing = os.path.join(self.tmp, "no-such-tzdata")
        resp = self.run_worker(boot_patch=f"s.OPTIONAL_READ_PATHS = ({missing!r},)")
        self.assertTrue(resp["ok"], resp)
        self.assertEqual(resp["enforcement"]["optional_absent"], [missing])

    def test_undeterminable_stdlib_is_an_error(self):
        saved = sys.path[:]
        try:
            sys.path[:] = [self.tmp]
            with self.assertRaises(sandbox.SandboxError):
                sandbox.runtime_read_paths([])
        finally:
            sys.path[:] = saved


# ------------------------------------------------- finding 2: transports
class _Listeners:
    """UDP, UNIX stream and UNIX datagram listeners that record what arrives."""

    def __init__(self, directory):
        self.received = []
        self.udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.udp.bind(("127.0.0.1", 0))
        self.path = os.path.join(directory, "s")
        self.unix = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.unix.bind(self.path)
        self.unix.listen(5)
        self.dgram = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
        self.dgram.bind(self.path + ".dgram")
        self.abstract = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.abstract.bind("\0xxagi-test-abstract")
        self.abstract.listen(5)
        for sock in (self.udp, self.unix, self.dgram, self.abstract):
            sock.settimeout(0.2)

    def drain(self):
        for sock in (self.udp, self.dgram):
            try:
                self.received.append(sock.recv(64))
            except OSError:
                pass
        for sock in (self.unix, self.abstract):
            try:
                conn, _ = sock.accept()
                self.received.append(b"connection")
                conn.close()
            except OSError:
                pass
        return self.received

    def close(self):
        for sock in (self.udp, self.unix, self.dgram, self.abstract):
            sock.close()


@needs_sandbox
class TransportTest(HardeningTest):
    def setUp(self):
        super().setUp()
        self.listen = _Listeners(self.mkdir("sock"))
        self.addCleanup(self.listen.close)
        self.tcp = socket.socket()
        self.tcp.bind(("127.0.0.1", 0))
        self.tcp.listen(5)
        self.other = socket.socket()
        self.other.bind(("127.0.0.1", 0))
        self.other.listen(5)
        self.addCleanup(self.tcp.close)
        self.addCleanup(self.other.close)

    def assert_all_denied(self, result, keys):
        for key in keys:
            self.assertEqual(result[key], "denied:PermissionError:13", f"{key}: {result[key]}")

    def test_udp_denied_without_network(self):
        self.make_probe()
        result = self.probe(f"udp {self.listen.udp.getsockname()[1]}")
        self.assert_all_denied(result, ("udp", "udp6"))
        self.assertEqual(self.listen.drain(), [])

    def test_udp_denied_even_with_network(self):
        port = self.tcp.getsockname()[1]
        self.make_probe(caps=("network",), ports=(port,))
        result = self.probe(f"udp {self.listen.udp.getsockname()[1]}")
        self.assert_all_denied(result, ("udp", "udp6"))
        self.assertEqual(self.listen.drain(), [])

    def test_unix_sockets_denied(self):
        for caps, ports in (((), ()), (("network",), (self.tcp.getsockname()[1],))):
            with self.subTest(caps=caps):
                self.make_probe(caps=caps, ports=ports)
                result = self.probe(f"unix {self.listen.path}")
                self.assert_all_denied(result, ("unix_stream", "unix_dgram", "socketpair_dgram",
                                                "unix_abstract"))
                self.assertEqual(self.listen.drain(), [])

    def test_tcp_without_network_capability(self):
        self.make_probe()
        result = self.probe(f"tcp {self.tcp.getsockname()[1]}")
        self.assert_all_denied(result, ("tcp", "tcp_explicit_proto", "sctp_stream", "mptcp", "raw",
                                        "packet", "netlink", "tcp_bind"))

    def test_tcp_with_network_capability(self):
        port, other = self.tcp.getsockname()[1], self.other.getsockname()[1]
        self.make_probe(caps=("network",), ports=(port,))
        result = self.probe(f"tcp {port}")
        self.assertEqual(result["tcp"], "ok:connected")
        self.assertEqual(result["tcp_explicit_proto"], "ok:connected")
        # Not TCP, so not covered by Landlock's port rules: denied by seccomp.
        self.assert_all_denied(result, ("sctp_stream", "mptcp", "raw", "packet", "netlink"))
        self.assertEqual(result["tcp_bind"], "denied:PermissionError:13")  # Landlock: no bind
        result = self.probe(f"tcp {other}")
        self.assertEqual(result["tcp"], "denied:PermissionError:13")    # Landlock: port not granted

    def test_io_uring_x32_and_i386_entry_points_denied(self):
        self.make_probe()
        result = self.probe("syscalls")
        self.assertEqual(result["io_uring_setup"], "denied:PermissionError:13")
        self.assertEqual(result["x32_socket"], "denied:PermissionError:13")
        # int 0x80 returns -errno in eax: -EACCES means the filter refused it.
        self.assertEqual(result["i386_getpid"], "ok:-13", result)


# ------------------------------------------------- finding 3: privileges
@needs_sandbox
class PrivilegeTest(HardeningTest):
    def setUp(self):
        super().setUp()
        self.make_probe()
        self.result = self.probe("privileges")

    def test_no_capabilities_in_the_worker(self):
        caps = self.result["caps"]
        self.assertEqual((caps["effective"], caps["permitted"], caps["inheritable"]), (0, 0, 0), caps)
        if self.result["euid"] == 0:
            self.assertEqual(caps["bounding"], 0, "UID 0 worker kept a capability bounding set")

    def test_hard_limits_cannot_be_raised(self):
        # Raising needs CAP_SYS_RESOURCE, which the worker no longer has even
        # as UID 0 (test above). The limits must be unchanged afterwards.
        for name in ("RLIMIT_AS", "RLIMIT_CPU", "RLIMIT_NOFILE", "RLIMIT_FSIZE", "RLIMIT_CORE"):
            self.assertEqual(self.result[name], "denied:ValueError:", name)
            self.assertEqual(self.result[name + "_after"], self.result[name + "_before"], name)

    def test_open_file_limit_enforced(self):
        self.assertEqual(self.result["open_200_files"], "denied:OSError:24")  # EMFILE
        self.assertLess(self.result["open_files_reached"], 64)

    def test_process_creation_denied_for_every_uid(self):
        self.make_probe()
        result = self.probe("syscalls")
        self.assertEqual(result["fork"], "denied:PermissionError:13", result)
        self.assertEqual(result["vfork_spawn"], "denied:PermissionError:13", result)


# ------------------------------------------------- unsupported environments
class UnsupportedEnvironmentTest(PluginTest):
    """Simulated systems where part of the enforcement can't be set up."""

    def run_worker(self, patch, required):
        mod = self.plugin_module("raise RuntimeError('plugin code must not run')\n")
        request = {"protocol": 1, "op": "describe",
                   "plugin": {"name": "p", "module": mod, "attr": "Plugin"},
                   "limits": {"timeout_seconds": 10, "memory_mb": 512},
                   "sandbox": {"read": [SRC, self.mod_dir], "write": [], "network_ports": None,
                               "required": required},
                   "context": {"root": None, "temp_dir": None, "output_dir": None, "options": {}},
                   "task": ""}
        boot = ("import sys; sys.path[:0] = sys.argv[1:]; import xxagi.sandbox as s; "
                f"{patch}; from xxagi.worker import main; main()")
        p = subprocess.run([sys.executable, "-I", "-S", "-B", "-c", boot, SRC, self.mod_dir],
                           input=json.dumps(request).encode(), capture_output=True, timeout=60)
        return json.loads(p.stdout)

    def test_no_seccomp_refuses_required_before_import(self):
        resp = self.run_worker("s.seccomp_supported = lambda: False", required=True)
        self.assertEqual(resp["error"]["kind"], "sandbox", resp)
        self.assertIn("seccomp", resp["error"]["message"])

    def test_other_architecture_refuses_required_before_import(self):
        resp = self.run_worker("s._x86_64_linux = lambda: False", required=True)
        self.assertEqual(resp["error"]["kind"], "sandbox", resp)
        self.assertIn("seccomp", resp["error"]["message"])
        self.assertIn("capability drop", resp["error"]["message"])

    def test_failed_capability_drop_refuses_in_any_mode(self):
        patch = ("def boom():\n    raise s.SandboxError('capset failed: simulated')\n"
                 "s.drop_capabilities = boom")
        boot_patch = "exec(" + repr(patch) + ", {'s': s})"
        for required in (True, False):
            resp = self.run_worker(boot_patch, required=required)
            self.assertEqual(resp["error"]["kind"], "sandbox", resp)
            self.assertIn("simulated", resp["error"]["message"])

    def test_best_effort_reports_what_is_missing_and_runs(self):
        resp = self.run_worker("s.seccomp_supported = lambda: False; s.landlock_abi = lambda: 0",
                               required=False)
        self.assertEqual(resp["error"]["kind"], "import")  # plugin code was reached
        self.assertFalse(resp["enforcement"]["seccomp"])
        self.assertFalse(resp["enforcement"]["filesystem"])
        self.assertTrue(resp["enforcement"]["rlimits"]["nproc_zero"],
                        "without seccomp, RLIMIT_NPROC=0 must be the fallback")


# ------------------------------------------------- finding 4: reply parsing
def _reply(data_json: bytes, output: str = "") -> bytes:
    return (b'{"protocol":1,"ok":true,"enforcement":{},"result":{"output":'
            + json.dumps(output).encode() + b',"ok":true,"warnings":[],"data":' + data_json + b"}}")


class ReplyBoundTest(unittest.TestCase):
    LIMIT = isolation.MAX_REPLY_STRUCTURE

    def test_too_many_values_rejected_before_parsing(self):
        raw = _reply(b'{"a":[' + b"0," * (self.LIMIT + 10) + b"0]}")
        with self.assertRaises(isolation.WorkerError) as cm:
            isolation.parse_response(raw)
        self.assertEqual(cm.exception.kind, "protocol")
        self.assertIn(f"more than {self.LIMIT} JSON values", cm.exception.message)

    def test_value_count_limit_is_exact_enough_for_valid_replies(self):
        # The largest data a worker can send: MAX_NODES values, validated.
        data = {"a": list(range(strictjson.MAX_NODES - 2))}
        obj = isolation.parse_response(_reply(json.dumps(data).encode()))
        self.assertEqual(len(obj["result"]["data"]["a"]), strictjson.MAX_NODES - 2)

    def test_commas_and_escapes_inside_strings_are_not_counted(self):
        # A valid 10M-character output made of commas, escaped quotes and
        # backslashes: far over the fast upper bound, still accepted.
        output = ('\\",[{' * 2_000_000)[:10_000_000]
        obj = isolation.parse_response(_reply(b"{}", output))
        self.assertEqual(obj["result"]["output"], output)

    def test_too_many_strings_rejected_without_materializing(self):
        raw = _reply(b'{"a":[' + b'"",' * (2 * self.LIMIT + 10) + b'""]}')
        tracemalloc.start()
        try:
            with self.assertRaises(isolation.WorkerError):
                isolation._decode_and_parse(bytearray(raw))
            peak = tracemalloc.get_traced_memory()[1]
        finally:
            tracemalloc.stop()
        self.assertLess(peak, 3 * len(raw), "string objects were materialized")

    def test_crafted_escape_runs_stay_linear(self):
        raw = b'{"protocol":1,"ok":true,"a":"' + b'\\",' * 8_000_000  # unterminated, 24 MB
        start = time.perf_counter()
        with self.assertRaises(isolation.WorkerError):
            isolation.parse_response(raw)
        self.assertLess(time.perf_counter() - start, 10.0)

    def test_deep_nesting_rejected(self):
        with self.assertRaises(isolation.WorkerError) as cm:
            isolation.parse_response(b"[" * (self.LIMIT + 1))
        self.assertEqual(cm.exception.kind, "protocol")

    def test_raw_buffer_released_before_parsing(self):
        out = bytearray(_reply(b'{"x":1}'))
        obj = isolation._decode_and_parse(out)
        self.assertEqual(obj["result"]["data"], {"x": 1})
        self.assertEqual(len(out), 0)

    def test_strict_json_rules_unchanged(self):
        for raw in (_reply(b'{"a":1,"a":2}'), _reply(b'{"a":NaN}'), _reply(b'{"a":' + b"9" * 2000 + b"}"),
                    b'{"protocol":1,"ok":true,"enforcement":{},"result":{}}', b"\xff"):
            with self.assertRaises(isolation.WorkerError, msg=raw[:40]):
                isolation.parse_response(raw)

    def test_peak_memory_for_rejected_hostile_reply_is_bounded(self):
        raw = bytearray(_reply(b'{"a":[' + b"0," * 8_000_000 + b"0]}"))  # 16 MB, 8M values
        size = len(raw)
        tracemalloc.start()
        try:
            with self.assertRaises(isolation.WorkerError):
                isolation._decode_and_parse(raw)
            peak = tracemalloc.get_traced_memory()[1]
        finally:
            tracemalloc.stop()
        # 0.3 built 8M int objects here (about 15x the reply size); now only
        # the decoded text and the regex pass's temporary strings exist.
        self.assertLess(peak, 4 * size)


@needs_sandbox
class ForgedReplyEndToEndTest(HardeningTest):
    def test_forged_oversized_reply_is_a_protocol_failure(self):
        self.make_probe()
        code, out, err = self.run_probe("forge")
        self.assertEqual(code, 3)
        self.assertIn("more than", err)
        self.assertIn("JSON values", err)


if __name__ == "__main__":
    unittest.main()
