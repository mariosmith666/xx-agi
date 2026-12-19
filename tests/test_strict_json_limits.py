"""Stage 0.2.2 regression tests: resource bounds of strict JSON.

Defects fixed (measured against 0.2.1 in docs/STAGE_0_2_2_REPORT.md):
* check() built a full children list per container before enforcing
  MAX_NODES (a 2M-element list peaked at ~278 MB before being rejected);
* there was no limit on string, key, aggregate or serialized size (a 50 MB
  string and 100 MB of small strings were accepted; a 3 MB string of NULs
  serialized to 18 MB).
"""
import json
import os
import time
import tracemalloc
import unittest
from unittest import mock

from helpers import TRUST, PluginTest, TempDirTest, run_cli, run_proc

from xxagi import strictjson
from xxagi.agent import AgentFailure, Result, validate_result
from xxagi.agents import researcher as researcher_mod
from xxagi.strictjson import MAX_DEPTH, MAX_JSON_BYTES, StrictJSONError, check, dumps


def compact(value):
    """Exact compact UTF-8 size, for values whose strings need no escaping."""
    return len(json.dumps(value, separators=(",", ":"), ensure_ascii=False).encode("utf-8"))


def strict_loads(text):
    def reject(token):
        raise AssertionError(f"non-standard JSON token {token}")
    return json.loads(text, parse_constant=reject)


def peak_bytes(fn, *args, **kw):
    """Peak memory allocated while running fn (tracemalloc)."""
    tracemalloc.start()
    try:
        fn(*args, **kw)
    except StrictJSONError:
        pass
    peak = tracemalloc.get_traced_memory()[1]
    tracemalloc.stop()
    return peak


class Explodes:
    calls = 0

    def _boom(self, *a, **k):
        type(self).calls += 1
        raise RuntimeError("agent hook executed")

    __str__ = __repr__ = __format__ = __iter__ = __len__ = __eq__ = __hash__ = _boom


class SizeLimitTest(unittest.TestCase):
    def rejects(self, value, fragment, **kw):
        with self.assertRaises(StrictJSONError) as cm:
            check(value, **kw)
        self.assertIn(fragment, str(cm.exception))
        return cm.exception

    def test_documented_default(self):
        self.assertEqual(MAX_JSON_BYTES, 16 * 1024 * 1024)

    def test_size_is_exact_compact_utf8_for_plain_values(self):
        for value in ({"a": ["x", "é", "東", "😀", 1.5, True, None, [], {}]},
                      ["ab"] * 1000, {"k" * 50: {"n": [False, -0.25]}}):
            with self.subTest(value=str(value)[:30]):
                self.assertEqual(check(value), compact(value))

    def test_string_exceeding_limit(self):
        err = self.rejects({"a": ["x" * 101]}, "string exceeds the 100-byte UTF-8 limit", max_bytes=100)
        self.assertEqual(err.path, "$['a'][0]")

    def test_single_string_exact_boundary(self):
        check("a" * 98, max_bytes=100)  # 98 + 2 quotes = 100
        self.rejects("a" * 99, "JSON size exceeds the 100-byte limit", max_bytes=100)
        self.rejects("a" * 101, "string exceeds", max_bytes=100)

    def test_dict_key_exceeding_limit(self):
        err = self.rejects({"ok": {"k" * 101: 1}}, "dict key exceeds the 100-byte UTF-8 limit",
                           max_bytes=100)
        self.assertEqual(err.path, "$['ok']")  # the container holding the key

    def test_dict_key_exact_boundary(self):
        value = {"k" * 94: 1}
        self.assertEqual(compact(value), 100)
        check(value, max_bytes=100)
        self.rejects({"k" * 95: 1}, "JSON size exceeds", max_bytes=100)

    def test_many_small_strings_exceed_aggregate(self):
        value = ["ab"] * 1000
        size = compact(value)
        check(value, max_bytes=size)
        err = self.rejects(value, f"JSON size exceeds the {size - 1}-byte limit", max_bytes=size - 1)
        self.assertEqual(err.path, "$")
        self.assertIn("reached at $[999]", err.reason)

    def test_aggregate_counts_keys_and_nested_levels(self):
        value = {"key%03d" % i: {"inner": ["v" * 10]} for i in range(100)}
        size = compact(value)
        check(value, max_bytes=size)
        self.rejects(value, "JSON size exceeds", max_bytes=size - 1)

    def test_multibyte_bytes_not_characters(self):
        for ch, width in (("é", 2), ("東", 3), ("😀", 4)):
            with self.subTest(ch=ch):
                n = 100 // width  # 100 bytes of string content
                text = ch * n
                self.assertEqual(len(text.encode("utf-8")), n * width)
                check(text, max_bytes=n * width + 2)
                self.rejects(text, "JSON size exceeds", max_bytes=n * width + 1)
                # Character count is far below the limit, the byte count isn't:
                self.rejects([ch * 60], "string exceeds the 100-byte UTF-8 limit", max_bytes=100)
                self.assertLess(60, 100)

    def test_multibyte_key(self):
        self.rejects({"é" * 51: 0}, "dict key exceeds the 100-byte UTF-8 limit", max_bytes=100)
        check({"é" * 47: 0}, max_bytes=100)  # 94 + 3 + 1 + 2 = 100

    def test_oversized_string_is_never_copied(self):
        big = "é" * (MAX_JSON_BYTES + 1)  # more characters than the byte limit
        self.assertLess(peak_bytes(check, {"v": big}), 1_000_000)

    def test_shared_references_counted_per_occurrence(self):
        s = "x" * 60
        check([s], max_bytes=100)
        self.rejects([s, s], "JSON size exceeds", max_bytes=100)  # 127 bytes once serialized

    def test_exponential_shared_dag_rejected_quickly(self):
        a = ["z" * 1000]
        for _ in range(40):  # 2**40 leaves if expanded
            a = [a, a]
        start = time.perf_counter()
        self.assertLess(peak_bytes(check, a), 1_000_000)
        self.assertLess(time.perf_counter() - start, 5)

    def test_integers_and_floats_count_toward_size(self):
        value = [10 ** 300] * 10  # 301 digits each
        self.assertLessEqual(check(value), compact(value))
        self.rejects(value, "JSON size exceeds", max_bytes=1000)


class ContainerBoundsTest(unittest.TestCase):
    def test_large_list_rejected_without_temporary_children_list(self):
        big = list(range(strictjson.MAX_NODES + 500_000))
        start = time.perf_counter()
        peak = peak_bytes(check, big)
        self.assertLess(peak, 1_000_000)  # 0.2.1 needed ~200 MB here
        self.assertLess(time.perf_counter() - start, 30)

    def test_large_dict_rejected_without_temporary_children_list(self):
        with mock.patch.object(strictjson, "MAX_NODES", 20_000):
            d = {str(i): i for i in range(50_000)}
            with self.assertRaises(StrictJSONError) as cm:
                check(d)
            self.assertIn("more than 20000 values", str(cm.exception))
            self.assertLess(peak_bytes(check, d), 100_000)

    def test_large_valid_containers_accepted(self):
        check(list(range(500_000)))
        check({f"k{i}": [i, str(i)] for i in range(100_000)})

    def test_node_limit_exact_boundary(self):
        with mock.patch.object(strictjson, "MAX_NODES", 100):
            check([0] * 99)  # 99 elements + the list = 100 values
            with self.assertRaises(StrictJSONError):
                check([0] * 100)

    def test_depth_exact_boundary_and_path(self):
        v = 1
        for _ in range(MAX_DEPTH):
            v = [v]
        check(v)  # exactly 64 levels
        with self.assertRaises(StrictJSONError) as cm:
            check([v])
        self.assertIn(f"deeper than {MAX_DEPTH}", str(cm.exception))
        self.assertTrue(cm.exception.path.startswith("$" + "[0]" * MAX_DEPTH))

    def test_very_deep_nesting_is_iterative(self):
        v = []
        for _ in range(300_000):
            v = [v]
        self.assertLess(peak_bytes(check, v), 1_000_000)

    def test_cycles_detected_with_path(self):
        d = {"a": {"b": []}}
        d["a"]["b"].append(d["a"])
        with self.assertRaises(StrictJSONError) as cm:
            check(d)
        self.assertEqual((cm.exception.path, cm.exception.reason), ("$['a']['b'][0]", "circular reference"))
        lst = []
        lst.append((1, lst))
        with self.assertRaises(StrictJSONError):
            check(lst)

    def test_shared_references_still_allowed(self):
        shared = {"x": [1, 2]}
        diamond = {"l": [shared, shared], "r": {"s": shared}}
        check(diamond)
        self.assertEqual(strict_loads(dumps(diamond))["r"]["s"], {"x": [1, 2]})

    def test_container_changing_during_validation(self):
        class Mutating:
            def __iter__(self):
                return self

            def __next__(self):
                raise RuntimeError("dictionary changed size during iteration")

        real_iter = iter
        with mock.patch.object(strictjson, "iter", create=True,
                               new=lambda x: Mutating() if isinstance(x, type({}.items())) else real_iter(x)):
            with self.assertRaises(StrictJSONError) as cm:
                check({"a": {"b": 1}})
        self.assertIn("container changed during validation", str(cm.exception))


class DumpsLimitTest(unittest.TestCase):
    def test_valid_json_immediately_below_and_at_limit(self):
        value = {"hits": [{"path": f"d/f{i}.txt", "text": "é東😀 " * 5} for i in range(50)]}
        for kw in ({}, {"indent": 2}):
            with self.subTest(kw=kw):
                text = dumps(value, **kw)
                self.assertEqual(dumps(value, max_bytes=len(text), **kw), text)
                with self.assertRaises(StrictJSONError) as cm:
                    dumps(value, max_bytes=len(text) - 1, **kw)
                self.assertIn(f"serialized JSON exceeds the {len(text) - 1}-byte limit", str(cm.exception))
                self.assertTrue(text.isascii())  # ASCII: characters == UTF-8 bytes

    def test_escaping_expansion_caught_by_final_check(self):
        value = {"s": "\x00" * 1000}  # 1,008 bytes compact, ~6,000 serialized
        self.assertLess(check(value, max_bytes=2000), 2000)
        with self.assertRaises(StrictJSONError) as cm:
            dumps(value, max_bytes=2000)
        self.assertIn("serialized JSON exceeds", str(cm.exception))

    def test_buffer_never_far_beyond_limit(self):
        value = ["\x01" * 100] * 50_000  # ~30 MB if fully serialized
        with mock.patch.object(strictjson, "MAX_JSON_BYTES", 4_000_000):
            self.assertLess(peak_bytes(dumps, value), 16_000_000)

    def test_refuses_relaxing_options(self):
        for name, value in (("ensure_ascii", False), ("check_circular", False), ("default", str),
                            ("cls", json.JSONEncoder), ("allow_nan", True)):
            with self.subTest(name=name):
                with self.assertRaises(TypeError):
                    dumps({"v": 1}, **{name: value})

    def test_value_changed_after_check_is_rejected_not_converted(self):
        class ClassProperty:
            @property
            def __class__(self):
                raise RuntimeError("__class__ property executed")

        Explodes.calls = 0
        with mock.patch.object(strictjson, "check", lambda v, max_bytes=None: 0):
            for bad, fragment in ((object(), "unsupported type object"),
                                  (Explodes(), "unsupported type Explodes"),
                                  (ClassProperty(), "serialization failed: RuntimeError"),
                                  (float("nan"), "serialization failed: ValueError")):
                with self.subTest(fragment=fragment):
                    with self.assertRaises(StrictJSONError) as cm:
                        dumps({"v": [bad]})
                    self.assertIn(fragment, str(cm.exception))
        self.assertEqual(Explodes.calls, 0)

    def test_malicious_objects_still_rejected_inside_large_values(self):
        Explodes.calls = 0
        for value in ([("x" * 100)] * 1000 + [Explodes()], {"big": "y" * 10_000, "bad": [Explodes()]}):
            with self.assertRaises(StrictJSONError) as cm:
                check(value)
            self.assertIn("unsupported type Explodes", str(cm.exception))
        with self.assertRaises(StrictJSONError):
            check(["x" * 200, Explodes()], max_bytes=100)  # size limit hit first
        self.assertEqual(Explodes.calls, 0)

    def test_message_clipping(self):
        long = "m" * 100_000
        self.assertLess(len(strictjson.clip(long)), 2100)
        self.assertIn("[truncated, 100000 characters total]", strictjson.clip(long))
        self.assertEqual(strictjson.clip("short"), "short")


class ValidateResultLimitTest(unittest.TestCase):
    def test_oversized_data_is_contract_failure(self):
        with mock.patch.object(strictjson, "MAX_JSON_BYTES", 1000):
            with self.assertRaises(AgentFailure) as cm:
                validate_result("a", Result("x", data={"v": ["y" * 100] * 20}))
        self.assertEqual(cm.exception.kind, "contract")
        self.assertIn("Result.data: JSON size exceeds the 1000-byte limit", cm.exception.message)

    def test_oversized_warnings_list(self):
        with mock.patch.object(strictjson, "MAX_NODES", 10):
            with self.assertRaises(AgentFailure) as cm:
                validate_result("a", Result("x", warnings=["w"] * 11))
        self.assertIn("more than 10 entries", cm.exception.message)


PLUGIN = '''
class Big(Agent):
    name = "big"
    def run(self, task, ctx):
        n = int(task.split()[-1])
        return Result("o" * n, data={"d": "d" * n})

class Crash(Agent):
    name = "crash"
    def run(self, task, ctx):
        raise RuntimeError("boom")

class Loud(Agent):
    name = "loud"
    def run(self, task, ctx):
        raise RuntimeError("m" * 100000)
'''


class CliLimitTest(PluginTest):
    def setUp(self):
        super().setUp()
        mod = self.plugin_module(PLUGIN)
        self.eps = [self.ep("big", mod, "Big"), self.ep("crash", mod, "Crash"), self.ep("loud", mod, "Loud")]
        self.trust = "big,crash,loud"

    def cli(self, *argv):
        return run_cli(*argv, eps=self.eps, trust=self.trust)

    def test_serialization_failure_writes_no_partial_stdout(self):
        with mock.patch.object(strictjson, "MAX_JSON_BYTES", 5000):
            code, out, err = self.cli("run", "big", "3000", "--json")  # each field fits; document doesn't
            self.assertEqual(code, 3)
            payload = strict_loads(out)  # exactly one complete JSON document
            self.assertEqual(out.count("\n{") + out.startswith("{"), 1)
            self.assertNotIn("ooooo", out)
            self.assertEqual(payload["error"]["type"], "serialization")
            # The document's compact size is checked before serializing.
            self.assertIn("JSON size exceeds the 5000-byte limit", payload["error"]["message"])
            self.assertIn("use text mode", err)
            self.assertNotIn("Traceback", err)
            code, out, _ = self.cli("run", "big", "3000")  # text mode unaffected
            self.assertEqual((code, len(out)), (0, 3001))

    def test_oversized_data_is_contract_failure_via_cli(self):
        with mock.patch.object(strictjson, "MAX_JSON_BYTES", 5000):
            code, out, err = self.cli("run", "big", "6000", "--json")
        self.assertEqual(code, 3)
        payload = strict_loads(out)
        self.assertEqual(payload["error"]["type"], "agent_contract")
        self.assertIn("exceeds the 5000-byte", payload["error"]["message"])

    def test_escaping_expansion_caught_at_output(self):
        # Compact size fits; the ASCII-escaped document doesn't.
        with mock.patch.object(strictjson, "MAX_JSON_BYTES", 30_000):
            code, out, err = run_cli("run", "analyst", "--json", stdin="é" * 4000 + " 1",
                                     eps=self.eps, trust=self.trust)
        self.assertEqual(code, 3)
        payload = strict_loads(out)
        self.assertEqual(payload["error"]["type"], "serialization")
        self.assertIn("serialized JSON exceeds the 30000-byte limit", payload["error"]["message"])

    def test_below_limit_succeeds(self):
        with mock.patch.object(strictjson, "MAX_JSON_BYTES", 5000):
            code, out, _ = self.cli("run", "big", "2000", "--json")
        self.assertEqual(code, 0)
        self.assertLessEqual(len(out), 5001)
        self.assertEqual(len(strict_loads(out)["output"]), 2000)

    def test_error_json_omits_oversized_steps(self):
        with mock.patch.object(strictjson, "MAX_JSON_BYTES", 5000):
            code, out, _ = self.cli("pipe", "big,crash", "3000", "--json")
        self.assertEqual(code, 3)
        payload = strict_loads(out)
        self.assertEqual(payload["error"]["type"], "agent_exception")
        self.assertEqual(payload["steps"], [])
        self.assertIn("exceeds the 5000-byte limit", payload["steps_omitted"])

    def test_huge_exception_message_is_clipped(self):
        code, out, err = self.cli("run", "loud", "x", "--json")
        self.assertEqual(code, 3)
        message = strict_loads(out)["error"]["message"]
        self.assertLess(len(message), 2200)
        self.assertIn("[truncated, 100000 characters total]", message)
        self.assertLess(len(err), 3000)


class ResearcherBudgetTest(TempDirTest):
    def test_data_budget_stops_collection_with_warning(self):
        for i in range(20):
            self.write(f"f{i:02}.txt", ("token " + "東" * 290 + "\n") * 50)
        with mock.patch.object(strictjson, "MAX_JSON_BYTES", 200_000):
            budget = researcher_mod.data_budget()
            code, out, err = run_cli("run", "researcher", "token", "--root", self.tmp, "-o", "limit=10000")
        self.assertEqual(budget, 150_000)
        self.assertEqual(code, 0)
        self.assertIn("result data reached the 150000-byte size budget", err)
        hits = out.count("\n")
        self.assertTrue(100 < hits < 200, hits)  # ~880 bytes per hit

    def test_budget_not_reached_in_normal_use(self):
        self.write("a.txt", "token\n" * 100)
        code, out, err = run_cli("run", "researcher", "token", "--root", self.tmp, "--json")
        data = strict_loads(out)["data"]
        self.assertEqual((code, data["size_capped"], len(data["hits"])), (0, False, 50))


class RealLimitEndToEndTest(TempDirTest):
    """No patching: the shipped 16 MiB limit, through a real process."""

    def setUp(self):
        super().setUp()
        for d, ch in (("ascii", "a"), ("cjk", "東")):
            for i in range(10):
                self.write(f"{d}/f{i}.txt", ("token " + ch * 294 + "\n") * 1000)

    def test_largest_ascii_researcher_json_fits(self):
        p = run_proc("run", "researcher", "token", "--root", os.path.join(self.tmp, "ascii"),
                     "-o", "limit=10000", "--json")
        self.assertEqual(p.returncode, 0, p.stderr[-500:])
        self.assertLess(len(p.stdout), MAX_JSON_BYTES)
        self.assertEqual(len(strict_loads(p.stdout)["data"]["hits"]), 10_000)

    def test_oversized_cjk_json_is_refused_cleanly(self):
        root = os.path.join(self.tmp, "cjk")
        p = run_proc("run", "researcher", "token", "--root", root, "-o", "limit=10000", "--json")
        self.assertEqual(p.returncode, 3)
        payload = strict_loads(p.stdout)
        self.assertEqual(payload["error"]["type"], "serialization")
        self.assertLess(len(p.stdout), 2000)
        self.assertNotIn(b"Traceback", p.stderr)
        p = run_proc("run", "researcher", "token", "--root", root, "-o", "limit=10000")
        self.assertEqual(p.returncode, 0)  # text mode still returns every hit
        self.assertEqual(p.stdout.count(b"\n"), 10_000)


if __name__ == "__main__":
    unittest.main()
