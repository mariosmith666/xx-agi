"""Stage 0.2.1 regression tests: strict JSON contract.

Defect fixed: validate_result() and the CLI serializer used
`json.dumps(..., default=str)`, which silently turned unsupported objects
into strings and let an object with a failing __str__ crash the CLI with an
uncaught exception. These tests check that the defect is gone: unsupported
values are rejected (not stringified), agent code never runs during
validation or serialization, and every failure is a controlled exit.
"""
import json
import os
import re
import unittest
from unittest import mock

from helpers import SRC, TRUST, PluginTest, run_cli

from xxagi import strictjson
from xxagi.agent import AgentFailure, Result, validate_result
from xxagi.strictjson import MAX_DEPTH, MAX_INT_BITS, StrictJSONError, check


def strict_loads(text):
    """Parse JSON, failing on the non-standard NaN/Infinity tokens."""
    def reject(token):
        raise AssertionError(f"non-standard JSON token {token}")
    return json.loads(text, parse_constant=reject)


class Explodes:
    """Every hook raises, and counts its calls, to prove nothing runs it."""
    calls = 0

    def _boom(self, *a, **k):
        type(self).calls += 1
        raise RuntimeError("agent hook executed")

    __str__ = __repr__ = __format__ = __iter__ = __len__ = __eq__ = __hash__ = _boom


class StrictCheckUnitTest(unittest.TestCase):
    def assert_rejected(self, value, fragment):
        with self.assertRaises(StrictJSONError) as cm:
            check(value)
        self.assertIn(fragment, str(cm.exception))
        return cm.exception

    def test_valid_nested_json(self):
        value = {"a": [1, -2, 3.5, -0.0, True, False, None, "ü 東 \U0001F600"],
                 "b": {"c": {"d": [], "e": {}}}, "t": (1, ("x", 2.0)), "": "empty key"}
        check(value)
        self.assertEqual(strict_loads(strictjson.dumps(value)),
                         json.loads(json.dumps(value)))

    def test_shared_reference_is_not_a_cycle(self):
        shared = [1, 2]
        check({"x": shared, "y": shared, "z": [shared, shared]})

    def test_unsupported_custom_object(self):
        err = self.assert_rejected({"v": object()}, "unsupported type object")
        self.assertEqual(err.path, "$['v']")

    def test_nested_unsupported_objects(self):
        for value, path in (({"a": [{"b": {1, 2}}]}, "$['a'][0]['b']"),
                            ([[[[b"bytes"]]]], "$[0][0][0][0]"),
                            ({"a": (1, 2, frozenset())}, "$['a'][2]"),
                            ({"k": 1j}, "$['k']")):
            with self.subTest(path=path):
                self.assertEqual(self.assert_rejected(value, "unsupported type").path, path)

    def test_circular_references(self):
        d = {}
        d["self"] = d
        self.assert_rejected(d, "circular reference")
        lst = [1]
        lst.append({"back": lst})
        self.assertEqual(self.assert_rejected(lst, "circular reference").path, "$[1]['back']")

    def test_nan_and_infinity(self):
        for bad in (float("nan"), float("inf"), float("-inf")):
            with self.subTest(bad=bad):
                self.assert_rejected({"x": [bad]}, "non-finite float")

    def test_failing_str_is_never_called(self):
        Explodes.calls = 0
        self.assert_rejected({"v": Explodes()}, "unsupported type Explodes")
        self.assert_rejected({"v": [Explodes(), 1]}, "unsupported type Explodes")
        self.assertEqual(Explodes.calls, 0)

    def test_subclasses_of_json_types_rejected(self):
        class S(str):
            pass

        class D(dict):
            pass

        import enum

        class Color(enum.IntEnum):
            RED = 1

        for value, name in ((S("x"), "S"), (D(), "D"), (Color.RED, "Color")):
            with self.subTest(name=name):
                self.assert_rejected({"v": value}, f"unsupported type {name}")

    def test_metaclass_name_hook_not_run(self):
        class Meta(type):
            def __getattribute__(cls, item):
                raise RuntimeError("metaclass hook executed")

        class Sneaky(metaclass=Meta):
            pass

        self.assert_rejected({"v": Sneaky()}, "unsupported type Sneaky")

    def test_non_string_keys_rejected(self):
        for key in (1, 1.5, True, None, ("t",)):
            with self.subTest(key=key):
                self.assert_rejected({key: "v"}, "JSON keys must be str")

    def test_lone_surrogates_rejected(self):
        self.assert_rejected({"v": "bad\udcff"}, "lone surrogate")
        self.assert_rejected({"bad\ud800": 1}, "dict key is not valid Unicode")

    def test_integer_size_limit(self):
        check(2 ** (MAX_INT_BITS - 1))
        check(-(2 ** (MAX_INT_BITS - 1)))
        self.assert_rejected(2 ** MAX_INT_BITS, f"larger than {MAX_INT_BITS} bits")
        self.assert_rejected(10 ** 5000, "larger than")

    def test_depth_limit(self):
        ok = []
        for _ in range(MAX_DEPTH - 1):
            ok = [ok]
        check(ok)
        self.assert_rejected([ok], f"deeper than {MAX_DEPTH}")
        deep = []
        for _ in range(100_000):  # far past the recursion limit: no RecursionError
            deep = [deep]
        self.assert_rejected(deep, "deeper than")

    def test_node_limit(self):
        with mock.patch.object(strictjson, "MAX_NODES", 10):
            check(list(range(9)))
            self.assert_rejected(list(range(10)), "more than 10 values")

    def test_dumps_has_no_default_hook(self):
        with self.assertRaises(StrictJSONError):
            strictjson.dumps({"v": object()})
        for hook in ({"default": str}, {"cls": json.JSONEncoder}, {"allow_nan": True}):
            with self.subTest(hook=list(hook)):
                with self.assertRaises(TypeError):
                    strictjson.dumps({"v": 1}, **hook)

    def test_describe_exception_with_failing_str(self):
        class BadExc(Exception):
            def __str__(self):
                raise RuntimeError("nope")

        self.assertEqual(strictjson.describe_exception(BadExc()),
                         "BadExc: <exception message unavailable: __str__ failed>")
        self.assertEqual(strictjson.describe_exception(ValueError("x")), "ValueError: x")
        self.assertEqual(strictjson.describe_exception(KeyError()), "KeyError")


class ValidateResultUnitTest(unittest.TestCase):
    def assert_contract(self, result, fragment):
        with self.assertRaises(AgentFailure) as cm:
            validate_result("a", result)
        self.assertEqual(cm.exception.kind, "contract")
        self.assertIn(fragment, cm.exception.message)

    def test_valid_result_passes_unchanged(self):
        r = Result("out", data={"n": [1, {"k": "v"}]}, warnings=["w"])
        self.assertIs(validate_result("a", r), r)

    def test_rejects_instead_of_stringifying(self):
        Explodes.calls = 0
        self.assert_contract(Result("x", data={"v": Explodes()}), "Result.data['v']: unsupported type")
        self.assert_contract(Result("x", data={"v": object()}), "unsupported type object")
        self.assertEqual(Explodes.calls, 0)

    def test_result_subclass_rejected_without_touching_attributes(self):
        class Evil(Result):
            @property
            def output(self):
                raise RuntimeError("property executed")

            @output.setter
            def output(self, v):
                pass

        self.assert_contract(Evil("x"), "run() returned Evil, expected Result")

    def test_field_types_exact(self):
        class S(str):
            def __len__(self):
                raise RuntimeError("len executed")

        self.assert_contract(Result(S("x")), "Result.output is S")
        self.assert_contract(Result("x", ok=1), "Result.ok is int")
        self.assert_contract(Result("x", warnings=[S("w")]), "Result.warnings must be a list of str")
        self.assert_contract(Result("bad\udcff"), "Result.output is not valid Unicode")
        self.assert_contract(Result("x", warnings=["bad\udcff"]), "Result.warnings[0]")


class StrictSourceTest(unittest.TestCase):
    def test_no_default_hook_in_source(self):
        """No json call in src/ may pass default= (the original defect)."""
        offenders = []
        for dirpath, _, files in os.walk(SRC):
            for f in files:
                if f.endswith(".py"):
                    path = os.path.join(dirpath, f)
                    with open(path, encoding="utf-8") as fh:
                        for n, line in enumerate(fh, 1):
                            if re.search(r"\bdefault\s*=\s*str\b|json\.dumps?\([^)]*default\s*=", line):
                                offenders.append(f"{path}:{n}: {line.strip()}")
        self.assertEqual(offenders, [])


PLUGIN = '''
class Weird:
    pass

class BadStr:
    def __str__(self):
        raise RuntimeError("__str__ exploded")
    __repr__ = __str__

class BadExc(Exception):
    def __str__(self):
        raise RuntimeError("exception __str__ exploded")

class BadAgentError(AgentError):
    def __str__(self):
        raise RuntimeError("AgentError __str__ exploded")

def _cycle():
    d = {}
    d["self"] = d
    return d

CASES = {
    "valid": lambda: Result("ok", data={"a": [1, 2.5, None, True, {"b": "ü"}], "t": (1, 2)}),
    "object": lambda: Result("x", data={"v": Weird()}),
    "nested": lambda: Result("x", data={"a": [{"b": [Weird()]}]}),
    "cycle": lambda: Result("x", data=_cycle()),
    "nan": lambda: Result("x", data={"v": float("nan")}),
    "inf": lambda: Result("x", data={"v": [float("-inf")]}),
    "badstr": lambda: Result("x", data={"v": BadStr()}),
    "intkey": lambda: Result("x", data={1: "a"}),
    "surrogate": lambda: Result("bad \\udcff"),
    "set": lambda: Result("x", data={"v": {1, 2}}),
}

class Plugin(Agent):
    name = "probe"
    description = "Return the result named by the task."
    def run(self, task, ctx):
        key = task.split()[-1]
        if key == "raise_badexc":
            raise BadExc()
        if key == "raise_badagenterror":
            raise BadAgentError()
        return CASES[key]()

class Leaky(Agent):
    """Keeps a reference to its data and corrupts it after validation."""
    name = "leaky"
    store = {}
    def run(self, task, ctx):
        Leaky.store = {"v": 1}
        return Result("x", data=Leaky.store)

class After(Agent):
    name = "after"
    def run(self, task, ctx):
        Leaky.store["v"] = BadStr()      # mutate the earlier step's validated data
        return Result("done", data={"ok": True})
'''


class PluginStrictJsonTest(PluginTest):
    def setUp(self):
        super().setUp()
        mod = self.plugin_module(PLUGIN)
        self.eps = [self.ep("probe", mod), self.ep("leaky", mod, "Leaky"), self.ep("after", mod, "After")]
        self.trust = "probe,leaky,after"

    def cli(self, *argv):
        return run_cli(*argv, eps=self.eps, trust=self.trust)

    def test_valid_nested_json_from_plugin(self):
        code, out, err = self.cli("run", "probe", "valid", "--json")
        self.assertEqual(code, 0, err)
        self.assertEqual(strict_loads(out)["data"],
                         {"a": [1, 2.5, None, True, {"b": "ü"}], "t": [1, 2]})

    def test_invalid_structured_data_is_controlled_contract_failure(self):
        cases = {
            "object": "Result.data['v']: unsupported type Weird",
            "nested": "Result.data['a'][0]['b'][0]: unsupported type Weird",
            "cycle": "Result.data['self']: circular reference",
            "nan": "Result.data['v']: non-finite float nan",
            "inf": "Result.data['v'][0]: non-finite float -inf",
            "badstr": "Result.data['v']: unsupported type BadStr",
            "intkey": "dict key of type int",
            "set": "unsupported type set",
            "surrogate": "Result.output is not valid Unicode",
        }
        for case, fragment in cases.items():
            for mode in ((), ("--json",)):
                with self.subTest(case=case, mode=mode):
                    code, out, err = self.cli("run", "probe", case, *mode)
                    self.assertEqual(code, 3)
                    self.assertIn("agent 'probe' contract", err)
                    self.assertIn(fragment, err)
                    self.assertNotIn("Traceback", err)
                    self.assertNotIn("object at 0x", out + err)  # never stringified
                    if mode:
                        payload = strict_loads(out)
                        self.assertEqual(payload["ok"], False)
                        self.assertEqual(payload["error"]["type"], "agent_contract")
                        self.assertEqual(payload["error"]["agent"], "probe")
                        self.assertIn(fragment, payload["error"]["message"])
                    else:
                        self.assertEqual(out, "")

    def test_json_output_after_contract_failure_in_pipeline(self):
        root = self.mkdir("docs")
        self.write("docs/a.txt", "find badstr\n")  # researcher output line ends in "badstr"
        code, out, err = self.cli("pipe", "researcher,probe", "badstr", "--root", root, "--json")
        self.assertEqual(code, 3, err)
        payload = strict_loads(out)
        self.assertEqual(set(payload), {"ok", "error", "steps"})
        self.assertEqual(payload["error"]["type"], "agent_contract")
        self.assertEqual([s["agent"] for s in payload["steps"]], ["researcher"])
        self.assertEqual(payload["steps"][0]["data"]["hits"][0]["text"], "find badstr")

    def test_exception_with_failing_str_is_controlled(self):
        code, out, err = self.cli("run", "probe", "raise_badexc", "--json")
        self.assertEqual(code, 3)
        self.assertNotIn("Traceback", err)
        self.assertEqual(strict_loads(out)["error"]["message"],
                         "BadExc: <exception message unavailable: __str__ failed>")

    def test_agent_error_with_failing_str_is_controlled(self):
        code, out, err = self.cli("run", "probe", "raise_badagenterror")
        self.assertEqual(code, 2)
        self.assertIn("probe: <exception message unavailable", err)
        self.assertNotIn("Traceback", err)

    def test_data_mutated_after_validation_is_caught_at_output(self):
        # 0.2.1/0.2.2: a later plugin mutated an earlier step's validated data in
        # the shared process, and the output stage had to catch it. Stage 0.3:
        # every plugin runs in its own worker, so the CLI holds an independent
        # copy and the mutation can't reach it at all.
        code, out, err = self.cli("pipe", "leaky,after", "x", "--json")
        self.assertEqual(code, 0, err)
        steps = strict_loads(out)  # stdout holds exactly one complete JSON document
        self.assertEqual(steps[0]["data"], {"v": 1})  # the value that was validated
        self.assertNotIn("BadStr", out)
        self.assertNotIn("Traceback", err)
        code, out, err = self.cli("pipe", "leaky,after", "x")  # text mode is unaffected
        self.assertEqual((code, out), (0, "done\n"))
        # The in-process attack is still caught when the same objects are
        # validated in one process (the built-in path).
        with self.assertRaises(strictjson.StrictJSONError):
            data = {"v": 1}
            validate_result("leaky", Result("x", data=data))
            data["v"] = object()
            strictjson.dumps(data)

    def test_builtin_json_output_still_strict(self):
        code, out, _ = self.cli("run", "analyst", "9" * 400 + " 1 2", "--json")
        self.assertEqual(code, 0)
        self.assertEqual(strict_loads(out)["data"]["numbers"]["count"], 2)


if __name__ == "__main__":
    unittest.main()
