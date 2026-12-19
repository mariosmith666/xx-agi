"""Shared test utilities. Standard library only."""
from __future__ import annotations

import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import textwrap
import unittest
import uuid
from contextlib import redirect_stderr, redirect_stdout
from unittest import mock

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
SRC = os.path.join(ROOT, "src")
if SRC not in sys.path:
    sys.path.insert(0, SRC)

from xxagi import plugin_admin, registry  # noqa: E402
from xxagi import plugin_config as pc  # noqa: E402
from xxagi.agent import ConfigError  # noqa: E402
from xxagi.cli import main  # noqa: E402
from xxagi.integrity import IntegrityError, inspect_files  # noqa: E402
from xxagi.sandbox import landlock_abi, seccomp_supported  # noqa: E402

TRUST = registry.TRUST_ENV  # Stage 0.2 variable; since 0.3 it only triggers a warning
CONFIG = pc.CONFIG_ENV
BROKEN_FINGERPRINT = "sha256:" + "0" * 64
# Plugin tests need a worker that may run. Where "required" enforcement is
# impossible (Landlock filesystem + TCP rules need ABI >= 4; since 0.3.1 the
# seccomp filter and capability drop need Linux x86_64), approvals use
# "best_effort"; tests that check enforcement itself are skipped there.
HAS_SANDBOX = landlock_abi() >= 4 and seccomp_supported()


def _names(trust):
    if not trust:
        return []
    return [n.strip() for n in (trust.split(",") if isinstance(trust, str) else trust) if n.strip()]


def approve(config, trust, eps):
    """Approve plugins in `config` through the Stage 0.3 trust file, exactly as
    `xx plugins trust NAME --grant ...` does, granting what each manifest declares.

    A name that can't be verified (not installed, ambiguous, built-in, no
    manifest, missing module) gets a record pinned to an impossible
    fingerprint: "approved earlier, broken now". That is the closest
    equivalent of listing a broken plugin in the Stage 0.2 trust variable.
    """
    names = _names(trust)
    if not names:
        return
    reg = registry.load_registry(entry_points=lambda group: list(eps or []), config_directory=config)
    for name in names:
        try:
            ep = plugin_admin._find(reg, name)
            files = inspect_files(name, ep.value, reg.import_path)
            plugin_admin.trust(reg, name, files.manifest.capabilities, pc.DEFAULT_TIMEOUT,
                               pc.DEFAULT_MEMORY_MB, None, (), not HAS_SANDBOX)
        except (ConfigError, IntegrityError):
            cfg = pc.load_trust(config)
            values = [str(e.value) for e in (eps or []) if e.name == name]
            cfg.records[name] = pc.TrustRecord(
                name, "trusted", pc.now_utc(), values[0] if len(values) == 1 else "missing:Plugin",
                None, BROKEN_FINGERPRINT)
            pc.save_trust(cfg)


class FakeEP:
    """Minimal stand-in for importlib.metadata.EntryPoint."""

    def __init__(self, name, value="x:Y", loader=None, dist="fake-dist"):
        self.name = name
        self.value = value
        self._loader = loader
        self.loaded = 0
        self.dist = type("Dist", (), {"name": dist})()

    def load(self):
        self.loaded += 1
        if self._loader is None:
            raise AssertionError("load() must not be called")
        return self._loader()


def run_cli(*argv, stdin=None, env=None, eps=None, trust=None, config=None):
    """Run the CLI in-process. Returns (exit_code, stdout, stderr).

    `eps` replaces installed-plugin discovery (default: no plugins), so the
    host environment can never influence results. `env` is applied on top of
    an environment without XXAGI_TRUSTED_PLUGINS or XXAGI_CONFIG_DIR.
    `config` is the trust/state directory (default: a fresh empty one, so the
    user's real configuration is never read). `trust` names plugins to
    approve in it first (see approve()).
    """
    tmp = None
    if config is None and _names(trust):
        tmp = tempfile.TemporaryDirectory()
        config = os.path.join(tmp.name, "cfg")
    elif config is None:  # never created: an absent config directory means "trust nothing"
        config = os.path.join(tempfile.gettempdir(), f"xxagi-test-absent-{uuid.uuid4().hex}")
    try:
        approve(config, trust, eps)
        out, err = io.StringIO(), io.StringIO()
        fake_in = io.StringIO(stdin if stdin is not None else "")
        fake_in.isatty = lambda: stdin is None  # type: ignore[method-assign]
        environ = {k: v for k, v in os.environ.items() if k not in (TRUST, CONFIG)}
        environ[CONFIG] = config
        environ.update(env or {})
        with mock.patch.dict(os.environ, environ, clear=True), \
                mock.patch.object(registry, "_entry_points", lambda group: list(eps or [])), \
                mock.patch.object(sys, "stdin", fake_in), redirect_stdout(out), redirect_stderr(err):
            code = main([str(a) for a in argv])
        return code, out.getvalue(), err.getvalue()
    finally:
        if tmp is not None:
            tmp.cleanup()


def run_json(*argv, **kw):
    code, out, err = run_cli(*argv, "--json", **kw)
    return code, json.loads(out) if out.strip() else None, err


def run_proc(*argv, stdin=b"", env=None, extra_path=(), timeout=60, config=None):
    """Run `python -m xxagi` in a subprocess with real stdin/stdout.

    `config` is the trust/state directory (default: a fresh empty one)."""
    tmp = None
    if config is None:
        tmp = tempfile.TemporaryDirectory()
        config = os.path.join(tmp.name, "cfg")
    try:
        environ = {k: v for k, v in os.environ.items() if k not in (TRUST, CONFIG)}
        environ["PYTHONPATH"] = os.pathsep.join([SRC, *extra_path])
        environ[CONFIG] = config
        environ.update(env or {})
        return subprocess.run([sys.executable, "-m", "xxagi", *map(str, argv)], input=stdin,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=environ,
                              timeout=timeout, cwd=ROOT)
    finally:
        if tmp is not None:
            tmp.cleanup()


class TempDirTest(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = os.path.realpath(self._tmp.name)
        self.addCleanup(self._cleanup)

    def _cleanup(self):
        for dirpath, dirnames, _ in os.walk(self.tmp):  # undo chmod 000 before delete
            for d in dirnames:
                try:
                    os.chmod(os.path.join(dirpath, d), 0o755)
                except OSError:
                    pass
        self._tmp.cleanup()

    def write(self, rel, content="", mode="w"):
        path = os.path.join(self.tmp, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, mode) as fh:
            fh.write(content)
        return path

    def mkdir(self, rel):
        path = os.path.join(self.tmp, rel)
        os.makedirs(path, exist_ok=True)
        return path


class PluginTest(TempDirTest):
    """Create real importable plugin modules in a temp directory."""

    def setUp(self):
        super().setUp()
        self.mod_dir = self.mkdir("_plugins")
        sys.path.insert(0, self.mod_dir)
        self.addCleanup(self._unimport)
        self._modules = []

    def _unimport(self):
        if self.mod_dir in sys.path:
            sys.path.remove(self.mod_dir)
        for m in self._modules:
            sys.modules.pop(m, None)

    def plugin_module(self, source):
        name = f"xxplug_{uuid.uuid4().hex[:12]}"
        code = "from xxagi.agent import Agent, AgentError, Result\n" \
               "from xxagi.options import IntOption\n" + textwrap.dedent(source)
        with open(os.path.join(self.mod_dir, name + ".py"), "w") as fh:
            fh.write(code)
        self._modules.append(name)
        return name

    def ep(self, name, module, attr="Plugin", capabilities=()):
        """Entry point for `module:attr`; also lists `name` in the module's
        manifest (Stage 0.3) with the given declared capabilities."""
        from importlib import metadata

        path = os.path.join(self.mod_dir, module + ".xxagi_plugin.json")
        manifest = {"manifest_version": 1, "plugin_api": 1, "plugins": {}}
        if os.path.exists(path):
            with open(path) as fh:
                manifest = json.load(fh)
        manifest["plugins"][name] = {"capabilities": list(capabilities)}
        with open(path, "w") as fh:
            json.dump(manifest, fh)
        return metadata.EntryPoint(name=name, value=f"{module}:{attr}", group=registry.GROUP)


def can_symlink():
    d = tempfile.mkdtemp()
    try:
        os.symlink(d, os.path.join(d, "probe"))
        return True
    except (OSError, NotImplementedError, AttributeError):
        return False
    finally:
        shutil.rmtree(d, ignore_errors=True)


CAN_SYMLINK = can_symlink()
IS_ROOT = hasattr(os, "geteuid") and os.geteuid() == 0
POSIX = os.name == "posix"
