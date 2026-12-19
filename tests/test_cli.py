import io
import json
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from xxagi import registry  # noqa: E402
from xxagi.cli import main  # noqa: E402


def run(*argv, stdin=None):
    out, err = io.StringIO(), io.StringIO()
    fake_in = io.StringIO(stdin) if stdin is not None else io.StringIO("")
    fake_in.isatty = lambda: stdin is None  # type: ignore[method-assign]
    with mock.patch.object(sys, "stdin", fake_in), redirect_stdout(out), redirect_stderr(err), \
            mock.patch.object(registry, "_entry_points", lambda group: []):
        code = main(list(argv))
    return code, out.getvalue(), err.getvalue()


class CliTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        root = self.tmp.name
        with open(os.path.join(root, "notes.txt"), "w") as f:
            f.write("latency 12 ms\nthroughput 300 rps\nlatency 18 ms on retry\n")
        os.makedirs(os.path.join(root, ".git"))
        with open(os.path.join(root, ".git", "x.txt"), "w") as f:
            f.write("latency 999\n")
        with open(os.path.join(root, "blob.bin"), "wb") as f:
            f.write(b"latency\0\1\2")
        self.root = root

    def tearDown(self):
        self.tmp.cleanup()

    def test_agents_lists_builtins(self):
        code, out, _ = run("agents")
        self.assertEqual(code, 0)
        self.assertIn("researcher", out)
        self.assertIn("analyst", out)

    def test_researcher_skips_vcs_and_binary(self):
        code, out, _ = run("run", "researcher", "latency", "--root", self.root, "--json")
        self.assertEqual(code, 0)
        data = json.loads(out)["data"]
        self.assertEqual([h["line"] for h in data["hits"]], [1, 3])
        self.assertTrue(all(h["path"] == "notes.txt" for h in data["hits"]))

    def test_researcher_requires_all_terms(self):
        code, out, _ = run("run", "researcher", "latency", "retry", "--root", self.root)
        self.assertEqual(code, 0)
        self.assertEqual(out.strip().count("\n"), 0)

    def test_researcher_limit_truncates(self):
        code, out, _ = run("run", "researcher", "latency", "--root", self.root,
                           "-o", "limit=1", "--json")
        self.assertEqual(code, 0)
        self.assertTrue(json.loads(out)["data"]["truncated"])

    def test_no_hits_exits_1(self):
        code, _, err = run("run", "researcher", "nonexistent-term", "--root", self.root)
        self.assertEqual(code, 1)
        self.assertIn("no result", err)

    def test_analyst_from_stdin(self):
        code, out, _ = run("run", "analyst", "--json", stdin="values 1 2 3 4\n")
        self.assertEqual(code, 0)
        nums = json.loads(out)["data"]["numbers"]
        self.assertEqual((nums["count"], nums["mean"], nums["median"]), (4, 2.5, 2.5))
        self.assertEqual(json.loads(out)["data"]["words"], 5)

    def test_pipe_researcher_into_analyst(self):
        code, out, _ = run("pipe", "researcher,analyst", "latency", "--root", self.root, "--json")
        self.assertEqual(code, 0)
        steps = json.loads(out)
        self.assertEqual([s["agent"] for s in steps], ["researcher", "analyst"])
        self.assertEqual(steps[1]["data"]["lines"], 2)

    def test_unknown_agent_is_usage_error(self):
        code, _, err = run("run", "nope", "x")
        self.assertEqual(code, 2)
        self.assertIn("unknown agent", err)

    def test_bad_option_is_usage_error(self):
        code, _, err = run("run", "analyst", "text", "-o", "novalue")
        self.assertEqual(code, 2)
        self.assertIn("KEY=VALUE", err)

    def test_empty_input_is_usage_error(self):
        code, _, err = run("run", "analyst")
        self.assertEqual(code, 2)

    def test_non_integer_option_is_error(self):
        # Stage 0.1 returned 3 (runtime error); Stage 0.2 validates options
        # up front and reports a configuration error (2).
        code, _, err = run("run", "analyst", "text", "-o", "top=abc")
        self.assertEqual(code, 2)


if __name__ == "__main__":
    unittest.main()
