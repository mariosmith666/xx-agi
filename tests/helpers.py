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

from xxagi import registry  # noqa: E402
from xxagi.cli import main  # noqa: E402

TRUST = registry.TRUST_ENV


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


def run_cli(*argv, stdin=None, env=None, eps=None):
    """Run the CLI in-process. Returns (exit_code, stdout, stderr).

    `eps` replaces installed-plugin discovery (default: no plugins), so the
    host environment can never influence results. `env` is applied on top of
    an environment with XXAGI_TRUSTED_PLUGINS removed.
    """
    out, err = io.StringIO(), io.StringIO()
    fake_in = io.StringIO(stdin if stdin is not None else "")
    fake_in.isatty = lambda: stdin is None  # type: ignore[method-assign]
    environ = {k: v for k, v in os.environ.items() if k != TRUST}
    environ.update(env or {})
    with mock.patch.dict(os.environ, environ, clear=True), \
            mock.patch.object(registry, "_entry_points", lambda group: list(eps or [])), \
            mock.patch.object(sys, "stdin", fake_in), redirect_stdout(out), redirect_stderr(err):
        code = main([str(a) for a in argv])
    return code, out.getvalue(), err.getvalue()


def run_json(*argv, **kw):
    code, out, err = run_cli(*argv, "--json", **kw)
    return code, json.loads(out) if out.strip() else None, err


def run_proc(*argv, stdin=b"", env=None, extra_path=(), timeout=60):
    """Run `python -m xxagi` in a subprocess with real stdin/stdout."""
    environ = {k: v for k, v in os.environ.items() if k != TRUST}
    environ["PYTHONPATH"] = os.pathsep.join([SRC, *extra_path])
    environ.update(env or {})
    return subprocess.run([sys.executable, "-m", "xxagi", *map(str, argv)], input=stdin,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=environ,
                          timeout=timeout, cwd=ROOT)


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

    def ep(self, name, module, attr="Plugin"):
        from importlib import metadata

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
