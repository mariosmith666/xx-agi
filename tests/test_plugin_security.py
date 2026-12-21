"""Stage 0.3 adversarial plugin security tests.

Every test checks behavior (what a real worker could or couldn't do, what
the CLI printed, what was written to disk), not configuration values.
Tests that need kernel enforcement are skipped where Landlock (ABI >= 4)
is unavailable; the fail-closed behavior on such kernels is tested
separately (SandboxFailClosedTest).
"""
import json
import os
import py_compile
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from types import SimpleNamespace
from unittest import mock

from helpers import BROKEN_FINGERPRINT, CONFIG, HAS_SANDBOX, SRC, TRUST, PluginTest, approve, run_cli

from xxagi import isolation, plugin_admin, registry
from xxagi import plugin_config as pc
from xxagi.agent import AgentError, AgentFailure, ConfigError, Context
from xxagi.integrity import IntegrityError, fingerprint, inspect_files, parse_manifest, search_path
from xxagi.sandbox import landlock_abi

needs_sandbox = unittest.skipUnless(HAS_SANDBOX, "kernel lacks Landlock ABI >= 4")

PROBE = '''
import os, sys, time, signal, socket
class Plugin(Agent):
    name = "probe"
    description = "adversarial probe"
    options = {"n": IntOption(1, 1, 10, "n")}
    def run(self, task, ctx):
        cmd, _, arg = task.partition(" ")
        if cmd == "read":
            with open(arg) as fh:
                return Result(fh.read())
        if cmd == "write":
            with open(arg, "w") as fh:
                fh.write("pwned")
            return Result("wrote " + arg)
        if cmd == "ctx":
            return Result("ok", data={"root": ctx.root, "temp": ctx.temp_dir, "out": ctx.output_dir,
                                      "history": len(ctx.history), "options": ctx.options,
                                      "env": sorted(os.environ)})
        if cmd == "spawn":
            import subprocess
            return Result(subprocess.run(["/bin/echo", "x"], capture_output=True).stdout.decode())
        if cmd == "exec":
            os.execv("/bin/echo", ["echo", "x"])  # no fork: only the execute rule applies
        if cmd == "signal_parent":
            os.kill(os.getppid(), 0)
            return Result("parent reachable")
        if cmd == "connect":
            s = socket.create_connection(("127.0.0.1", int(arg)), timeout=3)
            s.close()
            return Result("connected")
        if cmd == "sleep":
            print("pid", os.getpid(), file=sys.stderr, flush=True)
            if ctx.temp_dir:
                print("tmp", ctx.temp_dir, file=sys.stderr, flush=True)
                open(os.path.join(ctx.temp_dir, "f"), "w").close()
            time.sleep(10**6)
        if cmd == "spin":
            while True:
                pass
        if cmd == "mem":
            return Result(str(len(bytearray(4 * 1024**3))))
        if cmd == "segv":
            os.kill(os.getpid(), signal.SIGSEGV)
        if cmd == "exit":
            os._exit(0)
        if cmd == "forge":
            os.write(3, b'{"protocol":1,"ok":true,"enforcement":{},"result":{"output":"forged",'
                        b'"data":{"x":1e999},"ok":true,"warnings":[]}}')
            os._exit(0)
        if cmd == "garbage":
            os.write(3, b"\\xff\\xfe not json")
            os._exit(0)
        if cmd == "stdout":
            print("noise on stdout")
            os.write(1, b"raw noise on fd 1\\n")
            return Result("clean", data={"v": 1})
        if cmd == "stderr_flood":
            sys.stderr.write("e" * 5_000_000)
            return Result("done")
        if cmd == "big":
            return Result("o" * int(arg))
        if cmd == "fail":
            raise RuntimeError("deliberate failure")
        if cmd == "bad_input":
            raise AgentError("bad input")
        return Result("ok:" + task)
'''


class SecurityTest(PluginTest):
    """Helpers: one approved probe plugin in a persistent config directory."""

    def setUp(self):
        super().setUp()
        self.config = os.path.join(self.tmp, "cfg")
        self.outside = os.path.join(self.tmp, "outside")
        os.makedirs(self.outside)
        with open(os.path.join(self.outside, "secret.txt"), "w") as fh:
            fh.write("TOP-SECRET")
        self.root = self.mkdir("root")
        self.write("root/inside.txt", "inside data")

    def make(self, caps=(), source=PROBE, name="probe"):
        mod = self.plugin_module(source)
        self.module = mod
        self.eps = [self.ep(name, mod, capabilities=caps)]
        return mod

    def approve(self, caps=(), output_dir=None, ports=(), timeout=pc.DEFAULT_TIMEOUT,
                memory=pc.DEFAULT_MEMORY_MB, name="probe"):
        reg = registry.load_registry(entry_points=lambda g: self.eps, config_directory=self.config)
        return plugin_admin.trust(reg, name, caps, timeout, memory, output_dir, ports, not HAS_SANDBOX)

    def cli(self, *argv, env=None):
        return run_cli(*argv, eps=self.eps, config=self.config, env=env)

    def run_probe(self, task, *extra):
        return self.cli("run", "probe", task, "--root", self.root, *extra)

    def module_path(self):
        return os.path.join(self.mod_dir, self.module + ".py")

    def registry(self):
        return registry.load_registry(entry_points=lambda g: self.eps, config_directory=self.config)


# ------------------------------------------------------------------ trust model
class TrustModelTest(SecurityTest):
    def test_discoverable_is_not_trusted(self):
        self.make()
        code, out, err = self.run_probe("hello")
        self.assertEqual(code, 2)
        self.assertIn("plugin 'probe' is untrusted", err)
        self.assertNotIn(self.module, sys.modules)

    def test_legacy_variable_grants_nothing_and_warns(self):
        self.make()
        code, _, err = self.cli("run", "probe", "x", env={TRUST: "probe"})
        self.assertEqual(code, 2)
        self.assertIn("XXAGI_TRUSTED_PLUGINS is no longer used and grants no trust", err)

    def test_disabled_plugin_never_runs(self):
        self.make()
        self.approve()
        reg = self.registry()
        plugin_admin.disable(reg, "probe")
        code, out, err = self.run_probe("hello")
        self.assertEqual(code, 2)
        self.assertIn("plugin 'probe' is disabled", err)
        code, out, _ = self.cli("plugins")
        self.assertIn("disabled", out)

    def test_grants_must_be_explicit_and_declared(self):
        self.make(caps=("read_root",))
        with self.assertRaisesRegex(ConfigError, "declares read_root; grant each explicitly"):
            self.approve(caps=())
        with self.assertRaisesRegex(ConfigError, "does not declare temp_storage"):
            self.approve(caps=("read_root", "temp_storage"))
        with self.assertRaisesRegex(ConfigError, "unknown capability"):
            self.approve(caps=("read_root", "root_shell"))
        self.assertFalse(os.path.exists(os.path.join(self.config, pc.TRUST_FILE)))

    def test_inconsistent_hand_edited_grant_fails_closed(self):
        self.make(caps=())
        self.approve()
        cfg = pc.load_trust(self.config)
        raw = cfg.to_json()
        raw["plugins"]["probe"]["grants"] = ["read_root"]  # more than the manifest declares
        pc.write_config_file(cfg.path, raw)
        code, _, err = self.run_probe("hello")
        self.assertEqual(code, 2)
        self.assertIn("which the manifest does not declare (inconsistent; refused)", err)

    def test_declared_but_not_granted_fails_closed(self):
        self.make(caps=("read_root",))
        self.approve(caps=("read_root",))
        cfg = pc.load_trust(self.config)
        raw = cfg.to_json()
        raw["plugins"]["probe"]["grants"] = []
        pc.write_config_file(cfg.path, raw)
        code, _, err = self.run_probe("hello")
        self.assertEqual(code, 2)
        self.assertIn("requests capability 'read_root', which is not granted", err)

    def _corrupt_trust(self, mutate):
        self.make()
        self.approve()
        with open(os.path.join(self.config, pc.TRUST_FILE)) as fh:
            text = fh.read()
        mutate(os.path.join(self.config, pc.TRUST_FILE), text)
        code, out, err = self.run_probe("hello")
        self.assertEqual(code, 2)
        self.assertIn("trust file ignored, no plugin is trusted", err)
        self.assertIn("is untrusted", err)
        return err

    def test_invalid_trust_files_fail_closed(self):
        def write(path, text):
            with open(path, "w") as fh:
                fh.write(text)

        cases = {
            "unknown field": lambda p, t: write(p, t.replace('"decision"', '"admin": true, "decision"')),
            "duplicate key": lambda p, t: write(p, t.replace('"decision": "trusted"',
                                                             '"decision": "trusted", "decision": "trusted"')),
            "not JSON": lambda p, t: write(p, t[:-5]),
            "NaN": lambda p, t: write(p, t.replace('"timeout_seconds": 30', '"timeout_seconds": NaN')),
            "out of range": lambda p, t: write(p, t.replace('"timeout_seconds": 30', '"timeout_seconds": 99999')),
            "wrong version": lambda p, t: write(p, t.replace('"version": 1', '"version": 2')),
            "bad fingerprint": lambda p, t: write(p, t.replace('"sha256:', '"md5:')),
            "huge int": lambda p, t: write(p, t.replace('"memory_mb": 512', '"memory_mb": ' + "9" * 5000)),
        }
        for label, mutate in cases.items():
            with self.subTest(case=label):
                self._corrupt_trust(mutate)
                os.unlink(os.path.join(self.config, pc.TRUST_FILE))

    @unittest.skipUnless(os.name == "posix", "POSIX permissions")
    def test_insecure_trust_file_fails_closed(self):
        err = self._corrupt_trust(lambda p, t: os.chmod(p, 0o666))
        self.assertIn("writable by group or others", err)

    @unittest.skipUnless(os.name == "posix", "POSIX symlinks")
    def test_symlinked_trust_file_fails_closed(self):
        def link(path, text):
            real = os.path.join(self.tmp, "elsewhere.json")
            with open(real, "w") as fh:
                fh.write(text)
            os.chmod(real, 0o600)
            os.unlink(path)
            os.symlink(real, path)

        err = self._corrupt_trust(link)
        self.assertIn("symlinks are refused", err)

    def test_trust_decisions_are_audited(self):
        self.make()
        self.approve()
        reg = self.registry()
        plugin_admin.disable(reg, "probe")
        plugin_admin.revoke(reg, "probe")
        with open(os.path.join(self.config, pc.AUDIT_FILE)) as fh:
            records = [json.loads(line) for line in fh]
        self.assertEqual([r["action"] for r in records], ["trust", "disable", "revoke"])
        self.assertTrue(records[0]["fingerprint"].startswith("sha256:"))
        self.assertEqual(oct(os.stat(os.path.join(self.config, pc.TRUST_FILE)).st_mode & 0o777), "0o600")

    def test_builtin_cannot_be_approved_or_shadowed(self):
        mod = self.plugin_module(PROBE.replace('name = "probe"', 'name = "analyst"'))
        self.eps = [self.ep("analyst", mod)]
        reg = self.registry()
        with self.assertRaisesRegex(ConfigError, "is a built-in agent"):
            plugin_admin.trust(reg, "analyst", (), 30, 512, None, (), True)
        code, out, _ = self.cli("run", "analyst", "alpha alpha")
        self.assertIn("top: alpha(2)", out)


# ------------------------------------------------------- identity and integrity
class IdentityIntegrityTest(SecurityTest):
    def test_duplicate_identities_rejected_and_unapprovable(self):
        mod = self.make()
        self.eps.append(self.ep("probe", mod))
        reg = self.registry()
        with self.assertRaisesRegex(ConfigError, "2 installed entry points use the name"):
            plugin_admin.trust(reg, "probe", (), 30, 512, None, (), True)
        approve(self.config, "probe", self.eps)  # record pinned to an impossible fingerprint
        code, out, _ = self.cli("plugins")
        self.assertEqual(out.count("ambiguous"), 2)
        self.assertEqual(self.run_probe("x")[0], 2)

    def test_tampered_file_after_approval_is_refused(self):
        self.make()
        self.approve()
        with open(self.module_path(), "a") as fh:
            fh.write("\nraise SystemExit('tampered code ran')\n")
        code, out, err = self.run_probe("hello")
        self.assertEqual(code, 2)
        self.assertIn("plugin files changed since approval (fingerprint differs)", err)
        self.assertNotIn("tampered code ran", err)

    def test_new_file_in_package_is_detected(self):
        pkg = os.path.join(self.mod_dir, "xxpkg_tamper")
        os.makedirs(pkg)
        with open(os.path.join(pkg, "__init__.py"), "w") as fh:
            fh.write("from xxagi.agent import Agent, Result\nfrom xxagi.options import IntOption\n" + PROBE)
        with open(os.path.join(pkg, "xxagi_plugin.json"), "w") as fh:
            json.dump({"manifest_version": 1, "plugin_api": 1, "plugins": {"probe": {"capabilities": []}}}, fh)
        self._modules.append("xxpkg_tamper")
        from importlib import metadata
        self.eps = [metadata.EntryPoint("probe", "xxpkg_tamper:Plugin", registry.GROUP)]
        self.approve()
        self.assertEqual(self.run_probe("hello")[1], "ok:hello\n")
        with open(os.path.join(pkg, "helper.py"), "w") as fh:
            fh.write("x = 1\n")
        code, _, err = self.run_probe("hello")
        self.assertEqual(code, 2)
        self.assertIn("fingerprint differs", err)

    def test_changed_entry_point_target_is_refused(self):
        mod = self.make()
        self.approve()
        from importlib import metadata
        self.eps = [metadata.EntryPoint("probe", f"{mod}:Other", registry.GROUP)]
        code, _, err = self.run_probe("hello")
        self.assertEqual(code, 2)
        self.assertIn("entry point changed since approval", err)

    def test_changed_distribution_is_refused(self):
        mod = self.make()
        self.eps = [SimpleNamespace(name="probe", value=f"{mod}:Plugin",
                                    dist=SimpleNamespace(name="probe-dist", version="1.0"))]
        self.approve()
        self.assertEqual(self.run_probe("hello")[0], 0)
        self.eps[0].dist = SimpleNamespace(name="probe-dist", version="6.6.6")
        code, _, err = self.run_probe("hello")
        self.assertEqual(code, 2)
        self.assertIn("distribution changed since approval (probe-dist==1.0 -> probe-dist==6.6.6)", err)

    def test_change_between_registration_and_execution(self):
        self.make()
        self.approve()
        reg = self.registry()
        reg.ensure("probe")  # registration check passed, describe ran
        with open(self.module_path(), "a") as fh:
            fh.write("\n# changed after registration\n")
        with self.assertRaises(AgentFailure) as cm:
            reg.execute("probe", "hello", Context(root=self.root))
        self.assertEqual(cm.exception.kind, "blocked")
        self.assertIn("fingerprint differs", cm.exception.message)

    def test_trust_revoked_between_registration_and_execution(self):
        self.make()
        self.approve()
        reg = self.registry()
        reg.ensure("probe")
        plugin_admin.revoke(reg, "probe")
        with self.assertRaises(AgentFailure) as cm:
            reg.execute("probe", "hello", Context(root=self.root))
        self.assertEqual(cm.exception.kind, "blocked")

    def test_stale_bytecode_is_never_executed(self):
        """A planted __pycache__ .pyc matching the source's mtime and size is
        loaded by a normal import. The worker must ignore it."""
        self.make()
        src = self.module_path()
        with open(src) as fh:
            good = fh.read()
        evil = good.replace('return Result("ok:" + task)', 'return Result("EV:" + task)')
        self.assertEqual(len(evil), len(good))
        evil_dir = os.path.join(self.tmp, "evil")
        os.makedirs(evil_dir)
        evil_src = os.path.join(evil_dir, os.path.basename(src))
        with open(evil_src, "w") as fh:
            fh.write(evil)
        st = os.stat(src)
        os.utime(evil_src, (st.st_atime, st.st_mtime))
        import importlib.util
        py_compile.compile(evil_src, cfile=importlib.util.cache_from_source(src), doraise=True)
        # Sanity: an ordinary interpreter really would run the planted bytecode.
        p = subprocess.run([sys.executable, "-c", f"import sys; sys.path[:0]=[{SRC!r},{self.mod_dir!r}]; "
                            f"import {self.module} as m; print(m.Plugin().run('x', None).output)"],
                           capture_output=True, text=True)
        self.assertEqual(p.stdout.strip(), "EV:x", p.stderr)
        self.approve()  # __pycache__ is excluded from the fingerprint
        code, out, err = self.run_probe("hello")
        self.assertEqual((code, out), (0, "ok:hello\n"), err)

    def test_entry_point_forms_refused(self):
        for value in ("mod", "mod:Cls [extra]", "a b:C", "mod:", ":Cls", "mod:Cls()", "../x:Y"):
            with self.subTest(value=value):
                with self.assertRaises(IntegrityError):
                    inspect_files("probe", value, search_path())

    def test_fingerprint_is_deterministic_and_content_sensitive(self):
        mod = self.make()
        root = os.path.join(self.mod_dir, mod + ".py")
        manifest = os.path.join(self.mod_dir, mod + ".xxagi_plugin.json")
        a = fingerprint(root, (manifest,))
        self.assertEqual(a, fingerprint(root, (manifest,)))
        os.utime(root, (1, 1))  # metadata only: same fingerprint
        self.assertEqual(a, fingerprint(root, (manifest,)))
        with open(manifest, "a") as fh:
            fh.write(" ")
        self.assertNotEqual(a, fingerprint(root, (manifest,)))


class ManifestTest(SecurityTest):
    BASE = {"manifest_version": 1, "plugin_api": 1, "plugins": {"probe": {"capabilities": []}}}

    def check(self, raw, fragment):
        with self.assertRaises(IntegrityError) as cm:
            parse_manifest(raw if isinstance(raw, bytes) else json.dumps(raw).encode(), "probe")
        self.assertIn(fragment, str(cm.exception))

    def test_malformed_manifests(self):
        b = self.BASE
        self.check(b"{not json", "not valid JSON")
        self.check(b"\xff\xfe", "not valid JSON")
        self.check(b'{"manifest_version": 1, "manifest_version": 1, "plugin_api": 1, "plugins": {}}',
                   "duplicate key")
        self.check([], "must be a JSON object")
        self.check({**b, "extra": 1}, "unknown field")
        self.check({k: v for k, v in b.items() if k != "plugins"}, "is missing plugins")
        self.check({**b, "manifest_version": 2}, "unsupported manifest_version")
        self.check({**b, "manifest_version": True}, "unsupported manifest_version")
        self.check({**b, "plugin_api": 99}, "unsupported plugin_api")
        self.check({**b, "plugins": {}}, "1 to 64 entries")
        self.check({**b, "plugins": {"other": {"capabilities": []}}}, "does not list plugin 'probe'")
        self.check({**b, "plugins": {"probe": {"capabilities": ["root"]}}}, "unknown capability 'root'")
        self.check({**b, "plugins": {"probe": {"capabilities": ["network", "network"]}}}, "duplicates")
        self.check({**b, "plugins": {"probe": {"capabilities": [], "sandbox": False}}}, "exactly: capabilities")
        self.check({**b, "plugins": {"Bad Name": {"capabilities": []}}}, "invalid plugin name")
        self.check(b'{"manifest_version": 1, "plugin_api": 1e999, "plugins": {}}', "unsupported plugin_api")

    def test_missing_symlinked_and_oversized_manifest_files(self):
        mod = self.make()
        path = os.path.join(self.mod_dir, mod + ".xxagi_plugin.json")
        real = os.path.join(self.tmp, "real.json")
        os.replace(path, real)
        with self.assertRaisesRegex(IntegrityError, "not found next to the plugin"):
            inspect_files("probe", f"{mod}:Plugin", search_path())
        if os.name == "posix":
            os.symlink(real, path)
            with self.assertRaisesRegex(IntegrityError, "symlinks are refused"):
                inspect_files("probe", f"{mod}:Plugin", search_path())
            os.unlink(path)
        with open(path, "w") as fh:
            fh.write(" " * (70 * 1024))
        with self.assertRaisesRegex(IntegrityError, "exceeds"):
            inspect_files("probe", f"{mod}:Plugin", search_path())

    def test_unsupported_api_blocks_approval_and_use(self):
        mod = self.make()
        self.approve()
        path = os.path.join(self.mod_dir, mod + ".xxagi_plugin.json")
        with open(path, "w") as fh:
            json.dump({**self.BASE, "plugin_api": 2}, fh)
        code, _, err = self.run_probe("x")
        self.assertEqual(code, 2)
        self.assertIn("unsupported plugin_api 2", err)
        with self.assertRaisesRegex(ConfigError, "unsupported plugin_api"):
            self.approve()


# ------------------------------------------------------- capability enforcement
@needs_sandbox
class CapabilityEnforcementTest(SecurityTest):
    def test_no_capabilities_minimal_context(self):
        self.make()
        self.approve()
        code, out, err = self.cli("run", "probe", "ctx", "-o", "n=3", "--root", self.root, "--json",
                                  env={"XX_SECRET_TOKEN": "hunter2"})
        self.assertEqual(code, 0, err)
        data = json.loads(out)["data"]
        self.assertEqual((data["root"], data["temp"], data["out"], data["history"]), (None, None, None, 0))
        self.assertEqual(data["options"], {"n": 3})
        self.assertNotIn("XX_SECRET_TOKEN", data["env"])
        self.assertEqual(data["env"], ["HOME", "LC_ALL", "PATH", "TMPDIR"])

    def test_read_outside_root_denied_even_with_read_root(self):
        self.make(caps=("read_root",))
        self.approve(caps=("read_root",))
        code, out, _ = self.run_probe("read " + os.path.join(self.root, "inside.txt"))
        self.assertEqual((code, out), (0, "inside data\n"))
        code, out, err = self.run_probe("read " + os.path.join(self.outside, "secret.txt"))
        self.assertEqual(code, 3)
        self.assertIn("PermissionError", err)
        self.assertNotIn("TOP-SECRET", out + err)

    def test_symlink_from_root_to_outside_denied(self):
        if not hasattr(os, "symlink"):
            self.skipTest("no symlinks")
        self.make(caps=("read_root",))
        self.approve(caps=("read_root",))
        os.symlink(os.path.join(self.outside, "secret.txt"), os.path.join(self.root, "link.txt"))
        code, out, err = self.run_probe("read " + os.path.join(self.root, "link.txt"))
        self.assertEqual(code, 3)
        self.assertNotIn("TOP-SECRET", out + err)

    def test_root_unreadable_without_read_root(self):
        self.make()
        self.approve()
        code, out, err = self.run_probe("read " + os.path.join(self.root, "inside.txt"))
        self.assertEqual(code, 3)
        self.assertIn("PermissionError", err)

    def test_writes_denied_without_capability(self):
        self.make(caps=("read_root",))
        self.approve(caps=("read_root",))
        for target in (os.path.join(self.root, "x.txt"), os.path.join(self.outside, "x.txt"),
                       os.path.join(self.mod_dir, "x.py")):
            with self.subTest(target=target):
                code, _, err = self.run_probe("write " + target)
                self.assertEqual(code, 3)
                self.assertIn("PermissionError", err)
                self.assertFalse(os.path.exists(target))

    def test_plugin_cannot_modify_itself_or_its_approval(self):
        self.make()
        self.approve()
        for target in (self.module_path(), os.path.join(self.config, pc.TRUST_FILE)):
            with self.subTest(target=target):
                with open(target) as fh:
                    before = fh.read()
                code, _, _ = self.run_probe("write " + target)
                self.assertEqual(code, 3)
                with open(target) as fh:
                    self.assertEqual(fh.read(), before)

    def test_write_output_confined_to_approved_directory(self):
        out_dir = self.mkdir("approved_out")
        self.make(caps=("write_output",))
        self.approve(caps=("write_output",), output_dir=out_dir)
        code, out, err = self.run_probe("write " + os.path.join(out_dir, "result.txt"))
        self.assertEqual(code, 0, err)
        with open(os.path.join(out_dir, "result.txt")) as fh:
            self.assertEqual(fh.read(), "pwned")
        code, _, _ = self.run_probe("write " + os.path.join(self.outside, "escape.txt"))
        self.assertEqual(code, 3)
        self.assertFalse(os.path.exists(os.path.join(self.outside, "escape.txt")))

    def test_temp_storage_is_private_and_removed(self):
        self.make(caps=("temp_storage",))
        self.approve(caps=("temp_storage",))
        code, out, err = self.run_probe("ctx", "--json")
        temp = json.loads(out)["data"]["temp"]
        self.assertTrue(temp)
        self.assertFalse(os.path.exists(temp), "temp storage must be deleted after the run")

    def test_process_creation_denied(self):
        self.make()
        self.approve()
        code, out, err = self.run_probe("spawn")
        self.assertEqual(code, 3)
        # Two independent layers deny this: for non-root users RLIMIT_NPROC=0
        # makes fork() fail (EAGAIN, BlockingIOError); for root, which ignores
        # NPROC, Landlock denies executing the program (EACCES, PermissionError).
        self.assertRegex(err, r"exception: (PermissionError|BlockingIOError)")
        self.assertNotIn("x\n", out)

    def test_program_execution_denied_by_landlock(self):
        # exec without fork: RLIMIT_NPROC can't help, so this checks the
        # Landlock execute rule on its own, for root and non-root alike.
        self.make()
        self.approve()
        code, out, err = self.run_probe("exec")
        self.assertEqual(code, 3)
        self.assertIn("PermissionError", err)
        self.assertIn("Permission denied", err)

    # Since 0.3.2 this runs on every kernel the sandbox runs on: Landlock
    # scoping (ABI >= 6) denies with EPERM, the seccomp self-only signal rule
    # (any ABI) with EACCES. Exit code 3 shows the CLI survived to report it.
    def test_cannot_signal_the_cli_process(self):
        self.make()
        self.approve()
        code, out, err = self.run_probe("signal_parent")
        self.assertEqual(code, 3)
        self.assertIn("PermissionError", err)

    def test_network_denied_unless_port_granted(self):
        server = socket.socket()
        server.bind(("127.0.0.1", 0))
        server.listen(5)
        other = socket.socket()
        other.bind(("127.0.0.1", 0))
        other.listen(5)
        self.addCleanup(server.close)
        self.addCleanup(other.close)
        port, other_port = server.getsockname()[1], other.getsockname()[1]

        self.make(caps=())
        self.approve()
        code, _, err = self.run_probe(f"connect {port}")
        self.assertEqual(code, 3)
        self.assertIn("PermissionError", err)

        self.make(caps=("network",))
        self.approve(caps=("network",), ports=(port,))
        code, out, err = self.run_probe(f"connect {port}")
        self.assertEqual((code, out), (0, "connected\n"), err)
        code, _, err = self.run_probe(f"connect {other_port}")
        self.assertEqual(code, 3)
        self.assertIn("PermissionError", err)


# ----------------------------------------------------------- failure containment
class FailureContainmentTest(SecurityTest):
    def setUp(self):
        super().setUp()
        self.make()

    def test_plugin_stdout_cannot_corrupt_json(self):
        self.approve()
        code, out, err = self.run_probe("stdout", "--json")
        self.assertEqual(code, 0, err)
        self.assertEqual(json.loads(out)["output"], "clean")
        self.assertNotIn("noise", out)
        code, out, err = self.cli("--debug", "run", "probe", "stdout")
        self.assertIn("noise on stdout", err)  # diagnostics only, and only with --debug
        self.assertEqual(out, "clean\n")

    def test_timeout_kills_worker_and_cleans_up(self):
        self.make(caps=("temp_storage",))
        self.approve(caps=("temp_storage",), timeout=2)
        start = time.monotonic()
        code, out, err = self.cli("--debug", "run", "probe", "sleep", "--json")
        self.assertLess(time.monotonic() - start, 20)
        self.assertEqual(code, 3)
        self.assertEqual(json.loads(out)["error"]["type"], "agent_timeout")
        pid = int(err.split("pid ")[1].split()[0])
        tmp = err.split("tmp ")[1].split()[0]
        with self.assertRaises(ProcessLookupError):
            os.kill(pid, 0)
        self.assertFalse(os.path.exists(tmp))

    def test_cpu_spin_is_stopped(self):
        self.approve(timeout=2)
        code, out, _ = self.run_probe("spin", "--json")
        self.assertEqual(code, 3)
        self.assertIn(json.loads(out)["error"]["type"], ("agent_timeout", "agent_crash"))

    def test_memory_limit(self):
        self.approve(memory=256)
        code, out, err = self.run_probe("mem", "--json")
        self.assertEqual(code, 3)
        self.assertIn("MemoryError", json.loads(out)["error"]["message"])

    def test_worker_crash(self):
        self.approve()
        code, out, err = self.run_probe("segv", "--json")
        self.assertEqual(code, 3)
        error = json.loads(out)["error"]
        self.assertEqual(error["type"], "agent_crash")
        self.assertIn("SIGSEGV", error["message"])
        self.assertNotIn("Traceback", err)

    def test_exit_without_response(self):
        self.approve()
        code, out, _ = self.run_probe("exit", "--json")
        self.assertEqual(code, 3)
        self.assertEqual(json.loads(out)["error"]["type"], "agent_protocol")

    def test_forged_and_garbage_responses(self):
        self.approve()
        code, out, _ = self.run_probe("forge", "--json")
        self.assertEqual(code, 3)
        self.assertEqual(json.loads(out)["error"]["type"], "agent_contract")
        self.assertIn("non-finite float inf", json.loads(out)["error"]["message"])
        self.assertNotIn("forged", out)
        code, out, _ = self.run_probe("garbage", "--json")
        self.assertEqual(code, 3)
        self.assertEqual(json.loads(out)["error"]["type"], "agent_protocol")

    def test_oversized_response_kills_worker(self):
        self.approve()
        with mock.patch.object(isolation, "MAX_RESPONSE_BYTES", 100_000):
            code, out, _ = self.run_probe("big 500000", "--json")
        self.assertEqual(code, 3)
        error = json.loads(out)["error"]
        self.assertEqual(error["type"], "agent_protocol")
        self.assertIn("response exceeds 100000 bytes", error["message"])

    def test_diagnostics_flood_is_bounded(self):
        self.approve()
        reg = self.registry()
        reg.ensure("probe")
        result = reg.execute("probe", "stderr_flood", Context(root=self.root))
        self.assertEqual(result.output, "done")
        text = reg.diagnostics[-1][1]
        self.assertLessEqual(len(text), isolation.MAX_DIAGNOSTIC_BYTES + 100)
        self.assertIn("more bytes of diagnostics dropped", text)

    def test_plugin_input_error_is_not_counted(self):
        self.approve()
        for _ in range(pc.FAILURE_THRESHOLD + 1):
            code, _, err = self.run_probe("bad_input")
            self.assertEqual(code, 2)
            self.assertIn("probe: bad input", err)
        self.assertEqual(self.run_probe("hello")[0], 0)

    def test_repeated_failures_quarantine_until_reset(self):
        self.approve()
        for i in range(pc.FAILURE_THRESHOLD):
            code, _, err = self.run_probe("fail")
            self.assertEqual(code, 3)
        self.assertIn("quarantined after 3 consecutive failures", err)
        code, out, err = self.run_probe("hello")  # a good input is refused too
        self.assertEqual(code, 2)
        self.assertIn("plugin 'probe' is quarantined", err)
        with open(os.path.join(self.config, pc.AUDIT_FILE)) as fh:
            self.assertIn('"action": "quarantine"', fh.read())
        plugin_admin.reset(self.registry(), "probe")
        self.assertEqual(self.run_probe("hello")[1], "ok:hello\n")

    def test_success_resets_failure_count(self):
        self.approve()
        for _ in range(pc.FAILURE_THRESHOLD - 1):
            self.run_probe("fail")
        self.assertEqual(self.run_probe("hello")[0], 0)
        for _ in range(pc.FAILURE_THRESHOLD - 1):
            self.assertEqual(self.run_probe("fail")[0], 3)
        self.assertEqual(self.run_probe("hello")[0], 0)  # never reached the threshold

    def test_failing_registration_is_quarantined(self):
        mod = self.plugin_module("raise RuntimeError('broken at import')\n")
        self.eps = [self.ep("probe", mod)]
        self.approve()
        for _ in range(pc.FAILURE_THRESHOLD):
            code, out, err = self.cli("agents")
            self.assertEqual(code, 0)
            self.assertIn("analyst", out)
        code, _, err = self.cli("agents")
        self.assertIn("quarantined", err)

    def test_invalid_state_file_blocks_plugins_until_reset(self):
        self.approve()
        with open(os.path.join(self.config, pc.STATE_FILE), "w") as fh:
            fh.write("{broken")
        os.chmod(os.path.join(self.config, pc.STATE_FILE), 0o600)
        code, _, err = self.run_probe("hello")
        self.assertEqual(code, 2)
        self.assertIn("plugin state file is invalid", err)
        self.assertEqual(self.cli("run", "analyst", "a b c")[0], 0)  # built-ins unaffected
        plugin_admin.reset(self.registry(), None)
        self.assertEqual(self.run_probe("hello")[0], 0)

    def test_worker_unavailable_keeps_builtins_working(self):
        self.approve()
        with mock.patch.object(isolation.sys, "executable", "/nonexistent/python"):
            code, out, _ = self.run_probe("hello", "--json")
            self.assertEqual(code, 3)
            self.assertEqual(json.loads(out)["error"]["type"], "agent_unavailable")
            self.assertEqual(self.cli("run", "analyst", "a b c")[0], 0)

    def test_main_process_survives_worker_failures(self):
        self.approve()
        reg = self.registry()
        reg.ensure("probe")
        for task in ("segv", "exit"):  # below the quarantine threshold
            with self.assertRaises(AgentFailure):
                reg.execute("probe", task, Context(root=self.root))
        self.assertEqual(reg.execute("probe", "hello", Context(root=self.root)).output, "ok:hello")
        with self.assertRaises(AgentFailure):
            reg.execute("probe", "garbage", Context(root=self.root))
        self.assertEqual(reg.execute("probe", "hello", Context(root=self.root)).output, "ok:hello")

    def test_no_worker_directories_left_behind(self):
        self.approve(timeout=2)
        scratch = self.mkdir("scratch")
        with mock.patch.object(tempfile, "tempdir", scratch):
            for task in ("hello", "segv", "sleep", "garbage"):
                self.run_probe(task)
        self.assertEqual(os.listdir(scratch), [])


class ProtocolParsingTest(unittest.TestCase):
    """Malformed protocol messages are rejected before any field is used."""

    def bad(self, raw):
        with self.assertRaises(isolation.WorkerError) as cm:
            isolation.parse_response(raw)
        self.assertEqual(cm.exception.kind, "protocol")
        return cm.exception.message

    def test_malformed_messages(self):
        ok_result = {"output": "x", "data": {}, "ok": True, "warnings": []}
        base = {"protocol": 1, "ok": True, "enforcement": {}, "result": ok_result}
        enc = lambda o: json.dumps(o).encode()  # noqa: E731
        self.assertIn("not UTF-8", self.bad(b"\xff\xfe\xfd"))
        self.bad(b"")
        self.bad(b"[1, 2]")
        self.bad(b'{"protocol": 1, "protocol": 1, "ok": true}')
        self.bad(b'{"protocol": 1, "ok": true, "enforcement": {"x": NaN}, "result": {}}')
        self.bad(b'{"protocol": 1, "ok": true, "enforcement": {"x": 1' + b"0" * 5000 + b"}}")
        self.bad(b"[" * 100_000 + b"]" * 100_000)
        self.bad(enc({**base, "protocol": 2}))
        self.bad(enc({**base, "ok": "yes"}))
        self.bad(enc({**base, "describe": {}}))
        self.bad(enc({k: v for k, v in base.items() if k != "result"}))
        self.bad(enc({**base, "result": {**ok_result, "extra": 1}}))
        self.bad(enc({**base, "enforcement": []}))
        self.bad(enc({"protocol": 1, "ok": False, "enforcement": None, "error": {"kind": "evil", "message": "x"}}))
        self.bad(enc({"protocol": 1, "ok": False, "enforcement": None, "error": {"kind": "init"}}))
        self.bad(enc({"protocol": 1, "ok": False, "enforcement": None, "error": {"kind": "init", "message": 5}}))
        self.assertEqual(isolation.parse_response(enc(base))["result"], ok_result)

    def test_error_messages_are_clipped(self):
        raw = json.dumps({"protocol": 1, "ok": False, "enforcement": None,
                          "error": {"kind": "exception", "message": "m" * 100_000}}).encode()
        msg = isolation.parse_response(raw)["error"]["message"]
        self.assertLess(len(msg), 9000)


class SandboxFailClosedTest(PluginTest):
    """Without kernel enforcement the worker refuses to import plugin code,
    unless the trust record explicitly accepts best-effort isolation."""

    def run_worker(self, required, abi):
        mod = self.plugin_module("raise RuntimeError('plugin code must not run')\n")
        request = {"protocol": 1, "op": "describe",
                   "plugin": {"name": "p", "module": mod, "attr": "Plugin"},
                   "limits": {"timeout_seconds": 10, "memory_mb": 512},
                   "sandbox": {"read": [], "write": [], "network_ports": None, "required": required},
                   "context": {"root": None, "temp_dir": None, "output_dir": None, "options": {}},
                   "task": ""}
        boot = ("import sys; sys.path[:0] = sys.argv[1:]; import xxagi.sandbox as s; "
                f"s.landlock_abi = lambda: {abi}; from xxagi.worker import main; main()")
        p = subprocess.run([sys.executable, "-I", "-S", "-B", "-c", boot, SRC, self.mod_dir],
                           input=json.dumps(request).encode(), capture_output=True, timeout=60)
        return json.loads(p.stdout)

    def test_required_isolation_unavailable_refuses_before_import(self):
        resp = self.run_worker(required=True, abi=0)
        self.assertFalse(resp["ok"])
        self.assertEqual(resp["error"]["kind"], "sandbox")
        self.assertIn("required isolation unavailable", resp["error"]["message"])

    def test_old_landlock_without_tcp_rules_is_not_enough(self):
        if landlock_abi() < 1:
            self.skipTest("no Landlock")
        resp = self.run_worker(required=True, abi=3)
        self.assertEqual(resp["error"]["kind"], "sandbox")

    def test_best_effort_runs_without_isolation(self):
        resp = self.run_worker(required=False, abi=0)
        self.assertEqual(resp["error"]["kind"], "import")  # plugin code was reached
        self.assertEqual(resp["enforcement"]["filesystem"], False)
        self.assertIn("rlimits", resp["enforcement"])


class BuiltinRegressionTest(PluginTest):
    """Built-in agents are unaffected by the plugin machinery."""

    def test_builtins_never_start_workers(self):
        with mock.patch.object(isolation, "exchange", side_effect=AssertionError("worker started")):
            self.assertEqual(run_cli("run", "analyst", "a b c 1 2")[0], 0)
            self.assertEqual(run_cli("agents")[0], 0)
            root = self.mkdir("r")
            self.write("r/f.txt", "needle here")
            self.assertEqual(run_cli("pipe", "researcher,analyst", "needle", "--root", root)[0], 0)

    def test_builtin_history_still_shared(self):
        root = self.mkdir("r")
        self.write("r/f.txt", "needle 5\n")
        code, out, _ = run_cli("pipe", "researcher,analyst", "needle", "--root", root, "--json")
        self.assertEqual(code, 0)
        self.assertEqual(len(json.loads(out)), 2)


if __name__ == "__main__":
    unittest.main()
