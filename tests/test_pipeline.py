import json
import unittest
from unittest import mock

from helpers import TRUST, PluginTest, TempDirTest, run_cli, run_json

from xxagi import cli

AGENTS = """
class Echo(Agent):
    name = "echo"
    description = "Return the input unchanged."
    def run(self, task, ctx):
        ctx.options.setdefault("_calls", 0)
        return Result(output=task, data={"seen": task, "history": len(ctx.history)})

class Blank(Agent):
    name = "blank"
    def run(self, task, ctx):
        return Result(output="   ")

class Crash(Agent):
    name = "crash"
    def run(self, task, ctx):
        raise KeyError("missing key")

class Broken(Agent):
    name = "broken"
    def run(self, task, ctx):
        return "not a result"
"""


class PipelineTest(PluginTest):
    def setUp(self):
        super().setUp()
        mod = self.plugin_module(AGENTS)
        self.eps = [self.ep(n, mod, cls) for n, cls in
                    (("echo", "Echo"), ("blank", "Blank"), ("crash", "Crash"), ("broken", "Broken"))]
        self.trust = "echo,blank,crash,broken"
        self.write("docs/a.txt", "latency 12 ms\nthroughput 300\nlatency 18 ms\n")
        self.root = self.tmp + "/docs"

    def cli(self, *argv, **kw):
        return run_cli(*argv, eps=self.eps, trust=self.trust, **kw)

    def test_normal_execution(self):
        code, out, _ = self.cli("pipe", "researcher,analyst", "latency", "--root", self.root)
        self.assertEqual(code, 0)
        self.assertTrue(out.startswith("lines=2 "))

    def test_multiple_sequential_agents_pass_output(self):
        code, out, _ = self.cli("pipe", "echo,echo,echo,analyst", "one two three 3", "--json")
        self.assertEqual(code, 0)
        steps = json.loads(out)
        self.assertEqual([s["agent"] for s in steps], ["echo", "echo", "echo", "analyst"])
        # Stage 0.3: an isolated plugin gets only its own input, not earlier steps'
        # results (ctx.history is empty in the worker): data minimization.
        self.assertEqual([s["data"]["history"] for s in steps[:3]], [0, 0, 0])
        self.assertEqual([s["output"] for s in steps[:3]], ["one two three 3"] * 3)
        self.assertEqual(steps[3]["data"]["numbers"]["count"], 1)

    def test_missing_agent_fails_before_anything_runs(self):
        code, out, err = self.cli("pipe", "crash,nosuch", "x")
        self.assertEqual((code, out), (2, ""))
        self.assertIn("unknown agent 'nosuch'", err)
        self.assertNotIn("KeyError", err)  # crash never ran

    def test_agent_exception_keeps_prior_steps_in_json(self):
        code, out, err = self.cli("pipe", "echo,crash", "hello", "--json")
        self.assertEqual(code, 3)
        payload = json.loads(out)
        self.assertEqual(payload["ok"], False)
        self.assertEqual(payload["error"],
                         {"type": "agent_exception", "agent": "crash",
                          "message": "KeyError: 'missing key'"})
        self.assertEqual([s["agent"] for s in payload["steps"]], ["echo"])

    def test_empty_output_stops_pipeline(self):
        code, out, err = self.cli("pipe", "blank,analyst", "x")
        self.assertEqual(code, 1)
        self.assertIn("blank produced empty output; nothing to pass to analyst", err)

    def test_empty_output_as_last_step_is_fine(self):
        code, _, _ = self.cli("pipe", "echo,blank", "x")
        self.assertEqual(code, 0)

    def test_malformed_result_stops_pipeline(self):
        code, out, err = self.cli("pipe", "broken,analyst", "x", "--json")
        self.assertEqual(code, 3)
        self.assertEqual(json.loads(out)["error"]["type"], "agent_contract")

    def test_no_result_step_reported_in_json(self):
        code, out, err = self.cli("pipe", "researcher,analyst", "absent", "--root", self.root, "--json")
        self.assertEqual(code, 1)
        payload = json.loads(out)
        self.assertEqual(payload["agent"], "researcher")
        self.assertFalse(payload["ok"])

    def test_option_routed_to_declaring_agent(self):
        code, out, _ = self.cli("pipe", "researcher,analyst", "latency", "--root", self.root,
                                "-o", "limit=1", "-o", "top=1", "--json")
        self.assertEqual(code, 0)
        steps = json.loads(out)
        self.assertEqual(len(steps[0]["data"]["hits"]), 1)
        self.assertEqual(len(steps[1]["data"]["top_terms"]), 1)

    def test_option_not_declared_by_any_agent_in_pipe(self):
        code, _, err = self.cli("pipe", "echo,analyst", "x", "-o", "limit=5")
        self.assertEqual(code, 2)
        self.assertIn("unknown option 'limit' for echo, analyst (accepted: top)", err)


class CliValidationTest(TempDirTest):
    def test_unknown_agent(self):
        code, out, err = run_cli("run", "nope", "x")
        self.assertEqual((code, out), (2, ""))
        self.assertIn("unknown agent 'nope' (available: analyst, coder, researcher)", err)

    def test_empty_names_in_pipe(self):
        for spec in ("researcher,,analyst", ",", "analyst,"):
            with self.subTest(spec=spec):
                code, _, err = run_cli("pipe", spec, "x")
                self.assertEqual(code, 2)
                self.assertIn("empty name", err)

    def test_pipeline_length_limit(self):
        code, _, err = run_cli("pipe", ",".join(["analyst"] * 17), "x")
        self.assertEqual(code, 2)
        self.assertIn("limited to 16", err)

    def test_bad_option_syntax(self):
        cases = {"novalue": "expected KEY=VALUE", "=5": "bad option name",
                 "Top=5": "bad option name", "top=1 -o top=2": None}
        for raw, fragment in cases.items():
            if fragment is None:
                continue
            with self.subTest(raw=raw):
                code, _, err = run_cli("run", "analyst", "text", "-o", raw)
                self.assertEqual(code, 2)
                self.assertIn(fragment, err)

    def test_duplicate_option(self):
        code, _, err = run_cli("run", "analyst", "text", "-o", "top=1", "-o", "top=2")
        self.assertEqual(code, 2)
        self.assertIn("given more than once", err)

    def test_config_error_json_shape(self):
        code, data, _ = run_json("run", "analyst", "text", "-o", "top=-1")
        self.assertEqual(code, 2)
        self.assertEqual(data, {"ok": False, "steps": [], "error": {
            "type": "config", "agent": None,
            "message": "option top: must be between 0 and 1000, got -1"}})

    def test_input_size_limit(self):
        with mock.patch.object(cli, "MAX_INPUT_BYTES", 10):
            code, _, err = run_cli("run", "analyst", stdin="x" * 11)
            self.assertEqual(code, 2)
            self.assertIn("input exceeds 10 bytes", err)
            code, _, err = run_cli("run", "analyst", "x" * 11)
            self.assertEqual(code, 2)
            code, _, _ = run_cli("run", "analyst", stdin="xxxxxxxxx1")
            self.assertEqual(code, 0)

    def test_stdin_dash_and_omitted(self):
        for argv in (("run", "analyst", "-"), ("run", "analyst")):
            with self.subTest(argv=argv):
                code, out, _ = run_cli(*argv, stdin="alpha alpha 3\n")
                self.assertEqual(code, 0)
                self.assertIn("top: alpha(2)", out)

    def test_json_single_vs_pipe_shape(self):
        _, single, _ = run_json("run", "analyst", "a b c")
        self.assertEqual(set(single), {"agent", "ok", "output", "data", "warnings"})
        self.write("a.txt", "token 1\n")
        _, steps, _ = run_json("pipe", "researcher,analyst", "token", "--root", self.tmp)
        self.assertIsInstance(steps, list)

    def test_agents_lists_options(self):
        code, out, _ = run_cli("agents")
        self.assertEqual(code, 0)
        self.assertIn("-o limit=...  integer 1..10000, default 50", out)
        self.assertIn("-o top=...  integer 0..1000, default 10", out)

    def test_plugins_command_no_plugins(self):
        code, out, _ = run_cli("plugins")
        self.assertEqual(code, 0)
        self.assertIn("no plugins installed", out)

    def test_repeatable_output(self):
        for rel in ("b.txt", "a.txt", "d/c.txt"):
            self.write(rel, "token 5\n")
        runs = {run_cli("pipe", "researcher,analyst", "token", "--root", self.tmp, "--json")[1]
                for _ in range(5)}
        self.assertEqual(len(runs), 1)


if __name__ == "__main__":
    unittest.main()
