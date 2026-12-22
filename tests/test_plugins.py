import json
import sys
import unittest
from unittest import mock

from helpers import TRUST, FakeEP, PluginTest, run_cli

from xxagi import registry
from xxagi.agent import Agent, Result, register

VALID = """
class Plugin(Agent):
    name = "upper"
    description = "Uppercase the input."
    options = {"repeat": IntOption(1, 1, 5, "times to repeat")}

    def run(self, task, ctx):
        return Result(output=task.upper() * ctx.options["repeat"], data={"n": len(task)})
"""


class TrustPolicyTest(PluginTest):
    def test_valid_trusted_plugin_loads_and_runs(self):
        mod = self.plugin_module(VALID)
        eps = [self.ep("upper", mod)]
        code, out, _ = run_cli("agents", eps=eps, trust="upper")
        self.assertEqual(code, 0)
        self.assertIn("Uppercase the input. [plugin]", out)
        code, out, _ = run_cli("run", "upper", "hi", "-o", "repeat=2", eps=eps, trust="upper")
        self.assertEqual((code, out), (0, "HIHI\n"))

    def test_plugin_option_validated(self):
        mod = self.plugin_module(VALID)
        code, _, err = run_cli("run", "upper", "hi", "-o", "repeat=9",
                               eps=[self.ep("upper", mod)], trust="upper")
        self.assertEqual(code, 2)
        self.assertIn("option repeat: must be between 1 and 5", err)

    def test_untrusted_plugin_is_never_imported(self):
        ep = FakeEP("upper", "somemod:Plugin")
        code, _, err = run_cli("run", "upper", "hi", eps=[ep])
        self.assertEqual(code, 2)
        self.assertIn("unknown agent 'upper'", err)
        self.assertEqual(ep.loaded, 0)
        code, out, _ = run_cli("plugins", eps=[ep])
        self.assertIn("untrusted", out)
        self.assertIn("xx plugins trust upper", out)  # Stage 0.3: trust file, not the env var
        self.assertEqual(ep.loaded, 0)

    def test_untrusted_real_module_not_in_sys_modules(self):
        mod = self.plugin_module(VALID)
        run_cli("agents", eps=[self.ep("upper", mod)])
        self.assertNotIn(mod, sys.modules)

    def test_trust_list_parsing(self):
        self.assertEqual(registry.trusted_from_env({TRUST: " a, b ,,c "}), {"a", "b", "c"})
        self.assertEqual(registry.trusted_from_env({}), set())

    def test_missing_trusted_plugin_warns_builtins_work(self):
        code, out, err = run_cli("run", "analyst", "x y z", trust="ghost")
        self.assertEqual(code, 0)
        self.assertIn("trusted plugin 'ghost' missing", err)
        code, out, _ = run_cli("plugins", trust="ghost")
        self.assertIn("ghost", out)
        self.assertIn("missing", out)

    def test_missing_module_fails_cleanly(self):
        from importlib import metadata

        ep = metadata.EntryPoint("gone", "no_such_module_xyz:Plugin", registry.GROUP)
        code, out, err = run_cli("run", "analyst", "x y z", eps=[ep], trust="gone")
        self.assertEqual(code, 0)
        # Stage 0.3: found by the static check (no import attempted), not by an import error.
        self.assertIn("trusted plugin 'gone' rejected", err)
        self.assertIn("module 'no_such_module_xyz' not found", err)

    def test_duplicate_plugin_names_rejected(self):
        a, b = FakeEP("dup", "m1:A"), FakeEP("dup", "m2:B")
        code, out, _ = run_cli("plugins", eps=[a, b], trust="dup")
        self.assertEqual(out.count("rejected"), 2)
        self.assertIn("ambiguous: 2 installed entry points", out)
        self.assertEqual((a.loaded, b.loaded), (0, 0))
        code, _, err = run_cli("run", "dup", "x", eps=[a, b], trust="dup")
        self.assertEqual(code, 2)
        self.assertIn("trusted plugin 'dup' rejected", err)

    def test_plugin_cannot_replace_builtin(self):
        ep = FakeEP("analyst", "evil:Analyst")
        code, out, err = run_cli("run", "analyst", "alpha alpha", eps=[ep], trust="analyst")
        self.assertEqual(code, 0)
        self.assertIn("top: alpha(2)", out)  # the built-in ran
        self.assertIn("conflicts with built-in", err)
        self.assertEqual(ep.loaded, 0)

    def test_invalid_entry_point_name(self):
        ep = FakeEP("Bad Name", "m:X")
        _, out, _ = run_cli("plugins", eps=[ep], trust="Bad Name")
        self.assertIn("invalid name", out)
        self.assertEqual(ep.loaded, 0)

    def test_metadata_failure_does_not_break_builtins(self):
        def boom(group):
            raise RuntimeError("corrupt metadata")

        with mock.patch.object(registry, "_entry_points", boom):
            reg = registry.load_registry(trusted=set())
        self.assertIn("analyst", reg.agents)
        self.assertEqual(reg.plugins[0].status, "failed")


class InterfaceValidationTest(PluginTest):
    def assert_rejected(self, source, fragment, name="bad"):
        # Stage 0.3: plugin code runs only in a worker and only when the plugin
        # is listed or used, so a broken plugin is reported there, and
        # running it is an agent_init failure (exit 3) instead of "unknown agent".
        mod = self.plugin_module(source)
        eps = [self.ep(name, mod)]
        code, out, err = run_cli("run", "analyst", "words here", eps=eps, trust=name)
        self.assertEqual(code, 0, "built-ins must keep working")
        self.assertNotIn(fragment, err, "the plugin must not be loaded for a built-in run")
        code, out, err = run_cli("agents", eps=eps, trust=name)
        self.assertEqual(code, 0)
        self.assertIn("analyst", out)
        self.assertIn(f"trusted plugin '{name}' failed", err)
        self.assertIn(fragment, err)
        code, _, err = run_cli("run", name, "x", eps=eps, trust=name)
        self.assertEqual(code, 3)
        self.assertIn(f"agent '{name}' init:", err)
        self.assertIn(fragment, err)

    def test_not_an_agent_subclass(self):
        self.assert_rejected("class Plugin:\n    name = 'bad'\n    def run(self, t, c): pass\n",
                             "not an Agent subclass")

    def test_not_a_class(self):
        self.assert_rejected("def Plugin(task, ctx):\n    return None\n", "not an Agent subclass")

    def test_run_not_implemented(self):
        self.assert_rejected("class Plugin(Agent):\n    name = 'bad'\n", "does not implement run()")

    def test_invalid_class_name(self):
        self.assert_rejected("class Plugin(Agent):\n    name = 'Bad!'\n"
                             "    def run(self, t, c): return Result('x')\n", "invalid agent name")

    def test_name_mismatch(self):
        self.assert_rejected("class Plugin(Agent):\n    name = 'other'\n"
                             "    def run(self, t, c): return Result('x')\n",
                             "does not match entry-point name")

    def test_bad_options_declaration(self):
        self.assert_rejected("class Plugin(Agent):\n    name = 'bad'\n    options = {'n': 5}\n"
                             "    def run(self, t, c): return Result('x')\n", "is not an Option")

    def test_bad_description_type(self):
        self.assert_rejected("class Plugin(Agent):\n    name = 'bad'\n    description = 3\n"
                             "    def run(self, t, c): return Result('x')\n",
                             "description must be a string")

    def test_import_time_exception(self):
        self.assert_rejected("raise RuntimeError('boom at import')\n", "RuntimeError: boom at import")

    def test_import_time_sys_exit(self):
        self.assert_rejected("import sys\nsys.exit(7)\n", "SystemExit")

    def test_metaclass_raising_on_attribute_access_is_contained(self):
        # Stage 0.2.0: the RuntimeError escaped load_registry and crashed every command.
        # Stage 0.3: the class is only ever touched inside the worker.
        self.assert_rejected(
            "class Meta(type):\n"
            "    def __getattribute__(cls, item):\n"
            "        if item == 'name':\n"
            "            raise RuntimeError('metaclass exploded')\n"
            "        return type.__getattribute__(cls, item)\n"
            "class Plugin(Agent, metaclass=Meta):\n"
            "    def run(self, task, ctx):\n"
            "        return Result('x')\n",
            "RuntimeError: metaclass exploded", name="sneaky")
        code, out, err = run_cli("run", "analyst", "alpha alpha", eps=[], trust="")
        self.assertIn("top: alpha(2)", out)

    def test_register_decorator_validates(self):
        with self.assertRaises(ValueError):
            @register
            class NoName(Agent):
                def run(self, task, ctx):
                    return Result("")

    def test_control_chars_in_description_escaped(self):
        mod = self.plugin_module(
            "class Plugin(Agent):\n    name = 'shady'\n    description = 'hi\\x1b[2J there'\n"
            "    def run(self, t, c): return Result('x')\n")
        _, out, _ = run_cli("agents", eps=[self.ep("shady", mod)], trust="shady")
        self.assertNotIn("\x1b", out)
        self.assertIn("hi\\x1b[2J there", out)


class PluginRuntimeTest(PluginTest):
    def run_plugin(self, body, *extra, debug=False):
        mod = self.plugin_module("class Plugin(Agent):\n    name = 'p'\n" + body)
        argv = (["--debug"] if debug else []) + ["run", "p", "input", *extra]
        return run_cli(*argv, eps=[self.ep("p", mod)], trust="p")

    def test_initialization_failure(self):
        body = ("    def __init__(self):\n        raise ValueError('no config')\n"
                "    def run(self, t, c): return Result('x')\n")
        code, _, err = self.run_plugin(body)
        self.assertEqual(code, 3)
        self.assertIn("agent 'p' init: ValueError: no config", err)
        code, out, _ = self.run_plugin(body, "--json")
        self.assertEqual(code, 3)
        payload = json.loads(out)
        self.assertEqual(payload["error"]["type"], "agent_init")

    def test_execution_failure(self):
        code, out, err = self.run_plugin("    def run(self, t, c): raise RuntimeError('kaput')\n")
        self.assertEqual((code, out), (3, ""))
        self.assertIn("agent 'p' exception: RuntimeError: kaput", err)
        self.assertIn("--debug", err)
        self.assertNotIn("Traceback", err)

    def test_sys_exit_in_run_is_contained(self):
        code, _, err = self.run_plugin("    def run(self, t, c):\n        import sys\n        sys.exit(0)\n")
        self.assertEqual(code, 3)
        self.assertIn("agent 'p' exception: SystemExit", err)

    def test_execution_failure_debug_traceback(self):
        _, _, err = self.run_plugin("    def run(self, t, c): raise RuntimeError('kaput')\n", debug=True)
        self.assertIn("Traceback", err)

    def test_plugin_agent_error_is_usage_error(self):
        code, _, err = self.run_plugin("    def run(self, t, c): raise AgentError('bad input')\n")
        self.assertEqual(code, 2)
        self.assertIn("p: bad input", err)

    def test_malformed_outputs(self):
        cases = {
            "return {'output': 'x'}": "returned dict, expected Result",
            "return None": "returned NoneType, expected Result",
            "return Result(output=5)": "Result.output is int",
            "return Result('x', data=[1])": "Result.data is list",
            "return Result('x', ok='yes')": "Result.ok is str",
            "return Result('x', data={'v': float('nan')})": "non-finite float nan",
            "return Result('x', warnings='careful')": "Result.warnings must be a list",
        }
        for stmt, fragment in cases.items():
            with self.subTest(stmt=stmt):
                code, out, err = self.run_plugin(f"    def run(self, t, c): {stmt}\n")
                self.assertEqual((code, out), (3, ""))
                self.assertIn("agent 'p' contract", err)
                self.assertIn(fragment, err)

    def test_plugin_no_result(self):
        code, _, err = self.run_plugin("    def run(self, t, c): return Result('', ok=False)\n")
        self.assertEqual(code, 1)

    def test_plugin_warnings_reach_stderr_escaped(self):
        code, out, err = self.run_plugin(
            "    def run(self, t, c): return Result('ok', warnings=['careful\\x1b[0m'])\n")
        self.assertEqual((code, out), (0, "ok\n"))
        self.assertIn("xx: warning: p: careful\\x1b[0m", err)

    def test_undeclared_option_rejected(self):
        code, _, err = self.run_plugin("    def run(self, t, c): return Result('x')\n", "-o", "k=v")
        self.assertEqual(code, 2)
        self.assertIn("unknown option 'k' for p (accepted: none)", err)


class EntryPointCompatTest(unittest.TestCase):
    """_entry_points must work with every importlib.metadata return shape."""

    def test_selectable_shape(self):
        class Eps(list):
            def select(self, group):
                return [e for e in self if e.group == group]

        ep = mock.Mock(group=registry.GROUP)
        other = mock.Mock(group="other")
        with mock.patch.object(registry.metadata, "entry_points", lambda: Eps([ep, other])):
            self.assertEqual(registry._entry_points(registry.GROUP), [ep])

    def test_python39_dict_shape(self):
        ep = mock.Mock()
        with mock.patch.object(registry.metadata, "entry_points", lambda: {registry.GROUP: (ep,)}):
            self.assertEqual(registry._entry_points(registry.GROUP), [ep])
        with mock.patch.object(registry.metadata, "entry_points", lambda: {}):
            self.assertEqual(registry._entry_points(registry.GROUP), [])

    def test_real_interpreter_call(self):
        self.assertIsInstance(registry._entry_points(registry.GROUP), list)


class LegacyApiTest(unittest.TestCase):
    def test_available_and_get(self):
        from xxagi.agent import available, get

        with mock.patch.object(registry, "_entry_points", lambda g: []):
            self.assertEqual(sorted(available()), ["analyst", "coder", "researcher"])
            self.assertEqual(get("analyst").name, "analyst")


if __name__ == "__main__":
    unittest.main()
