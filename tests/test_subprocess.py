"""End-to-end checks through a real interpreter process, real stdin/stdout
and real installed-package metadata (no mocks)."""
import json
import os
import subprocess
import sys
import textwrap
import unittest

from helpers import POSIX, SRC, TRUST, TempDirTest, run_proc

from xxagi.sandbox import landlock_abi

import xxagi


class SmokeTest(TempDirTest):
    def test_version(self):
        p = run_proc("--version")
        self.assertEqual((p.returncode, p.stdout.decode().strip()), (0, f"xx {xxagi.__version__}"))

    def test_agents(self):
        p = run_proc("agents")
        self.assertEqual(p.returncode, 0)
        self.assertIn(b"researcher", p.stdout)

    def test_pipe_json_is_valid(self):
        with open(os.path.join(self.tmp, "a.txt"), "w") as fh:
            fh.write("latency 12\nlatency 18\n")
        p = run_proc("pipe", "researcher,analyst", "latency", "--root", self.tmp, "--json")
        self.assertEqual(p.returncode, 0, p.stderr)
        steps = json.loads(p.stdout, parse_constant=lambda c: self.fail(c))
        # Researcher text output carries "path:LINE:" prefixes, so the line
        # numbers 1 and 2 are counted alongside 12 and 18 (documented limitation).
        nums = steps[1]["data"]["numbers"]
        self.assertEqual((nums["count"], nums["min"], nums["max"]), (4, 1, 18))

    def test_invalid_utf8_stdin(self):
        p = run_proc("run", "analyst", "--json", stdin=b"caf\xe9 \xff\xfe 5 5\n")
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(json.loads(p.stdout)["data"]["numbers"]["count"], 2)

    def test_error_exit_codes(self):
        self.assertEqual(run_proc("run", "nosuch", "x").returncode, 2)
        self.assertEqual(run_proc("run", "analyst", "-o", "top=-1", stdin=b"x").returncode, 2)
        self.assertEqual(run_proc("run", "researcher", "zzz", "--root", self.tmp).returncode, 1)
        self.assertEqual(run_proc("bogus").returncode, 2)  # argparse usage error

    @unittest.skipUnless(POSIX, "SIGPIPE semantics are POSIX")
    def test_broken_pipe_is_quiet(self):
        with open(os.path.join(self.tmp, "big.txt"), "w") as fh:
            fh.write("x\n" * 50000)
        env = dict(os.environ, PYTHONPATH=SRC)
        env.pop(TRUST, None)
        producer = subprocess.Popen(
            [sys.executable, "-m", "xxagi", "run", "researcher", "x", "--root", self.tmp,
             "-o", "limit=10000"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env)
        producer.stdout.read(10)
        producer.stdout.close()  # reader goes away mid-stream
        _, err = producer.communicate(timeout=60)
        producer.stderr.close()
        self.assertIn(producer.returncode, (0, 141))
        self.assertNotIn(b"Traceback", err)

    def test_repeatability_across_processes(self):
        for rel in ("b.txt", "a.txt"):
            with open(os.path.join(self.tmp, rel), "w") as fh:
                fh.write("token 7\n")
        outs = {run_proc("pipe", "researcher,analyst", "token", "--root", self.tmp, "--json").stdout
                for _ in range(3)}
        self.assertEqual(len(outs), 1)


class InstalledPluginTest(TempDirTest):
    """A plugin installed through real dist-info metadata, discovered by the
    real importlib.metadata of the running interpreter (3.9 dict shape included)."""

    def setUp(self):
        super().setUp()
        self.site = os.path.join(self.tmp, "site")
        self.marker = os.path.join(self.tmp, "imported.marker")
        os.makedirs(os.path.join(self.site, "demo_xx_plugin-0.1.dist-info"))
        with open(os.path.join(self.site, "demo_xx_plugin.py"), "w") as fh:
            fh.write(textwrap.dedent(f"""
                try:  # proves the module was imported unsandboxed
                    open({self.marker!r}, "w").close()
                except OSError:  # Stage 0.3: denied inside the plugin worker (Landlock)
                    pass
                from xxagi.agent import Agent, Result

                class Demo(Agent):
                    name = "demo"
                    description = "Demo plugin."
                    def run(self, task, ctx):
                        return Result(output="demo:" + task)
            """))
        info = os.path.join(self.site, "demo_xx_plugin-0.1.dist-info")
        with open(os.path.join(info, "METADATA"), "w") as fh:
            fh.write("Metadata-Version: 2.1\nName: demo-xx-plugin\nVersion: 0.1\n")
        with open(os.path.join(info, "entry_points.txt"), "w") as fh:
            fh.write("[xxagi.agents]\ndemo = demo_xx_plugin:Demo\n")
        with open(os.path.join(self.site, "demo_xx_plugin.xxagi_plugin.json"), "w") as fh:
            fh.write('{"manifest_version": 1, "plugin_api": 1, "plugins": {"demo": {"capabilities": []}}}')

    def test_untrusted_is_listed_but_never_imported(self):
        p = run_proc("plugins", extra_path=[self.site])
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertIn(b"demo", p.stdout)
        self.assertIn(b"untrusted", p.stdout)
        p = run_proc("run", "demo", "x", extra_path=[self.site])
        self.assertEqual(p.returncode, 2)
        self.assertFalse(os.path.exists(self.marker))

    def test_trusted_is_loaded_and_runs(self):
        cfg = os.path.join(self.tmp, "cfg")
        p = run_proc("plugins", "trust", "demo", extra_path=[self.site], config=cfg)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertIn(b"pinned sha256:", p.stdout)
        p = run_proc("run", "demo", "hello", extra_path=[self.site], config=cfg)
        self.assertEqual((p.returncode, p.stdout), (0, b"demo:hello\n"), p.stderr)
        # Stage 0.3: the module was imported only inside the worker, where the
        # import-time write outside any approved directory was denied.
        if landlock_abi() >= 4:
            self.assertFalse(os.path.exists(self.marker))
        p = run_proc("plugins", extra_path=[self.site], config=cfg)
        self.assertIn(b"trusted", p.stdout)
        self.assertIn(b"verified", p.stdout)

    def test_legacy_trust_variable_grants_nothing(self):
        p = run_proc("run", "demo", "hello", extra_path=[self.site], env={TRUST: "demo"})
        self.assertEqual(p.returncode, 2)
        self.assertIn(b"no longer used and grants no trust", p.stderr)
        self.assertFalse(os.path.exists(self.marker))

if __name__ == "__main__":
    unittest.main()
