import json
import unittest
from unittest import mock

from helpers import run_cli, run_json

from xxagi.agent import AgentError, Context
from xxagi.agents import analyst as analyst_mod
from xxagi.agents.analyst import TOP_MAX, Analyst

TEXT = "alpha beta gamma alpha beta alpha\n"


class AnalystTopTest(unittest.TestCase):
    def test_zero_top_disables_terms(self):
        code, out, _ = run_cli("run", "analyst", "-o", "top=0", stdin=TEXT)
        self.assertEqual(code, 0)
        self.assertNotIn("top:", out)
        _, data, _ = run_json("run", "analyst", "-o", "top=0", stdin=TEXT)
        self.assertEqual(data["data"]["top_terms"], [])
        self.assertEqual(data["data"]["unique_terms"], 3)

    def test_negative_top_rejected(self):
        code, out, err = run_cli("run", "analyst", "-o", "top=-1", stdin=TEXT)
        self.assertEqual((code, out), (2, ""))
        self.assertIn(f"option top: must be between 0 and {TOP_MAX}, got -1", err)

    def test_excessive_top_rejected(self):
        for raw in (str(TOP_MAX + 1), "999999999", "9" * 18):
            with self.subTest(raw=raw):
                code, _, err = run_cli("run", "analyst", "-o", f"top={raw}", stdin=TEXT)
                self.assertEqual(code, 2)
                self.assertIn("must be between", err)

    def test_max_top_accepted(self):
        code, data, _ = run_json("run", "analyst", "-o", f"top={TOP_MAX}", stdin=TEXT)
        self.assertEqual(code, 0)
        self.assertEqual(len(data["data"]["top_terms"]), 3)

    def test_malformed_top_rejected(self):
        for raw in ("ten", "", "1.0", "1e2", " 3", "0b1", "NaN"):
            with self.subTest(raw=raw):
                code, _, err = run_cli("run", "analyst", "-o", f"top={raw}", stdin=TEXT)
                self.assertEqual(code, 2)
                self.assertIn("option top: expected an integer", err)

    def test_direct_api_validates_top(self):
        for value in (-1, TOP_MAX + 1, 2.5, False, None):
            with self.subTest(value=value):
                with self.assertRaises(AgentError):
                    Analyst().run(TEXT, Context(options={"top": value}))
        self.assertEqual(Analyst().run(TEXT, Context(options={"top": "1"})).data["top_terms"],
                         [("alpha", 3)])


class AnalystInputTest(unittest.TestCase):
    def test_empty_input(self):
        for text in ("", "   \n\t "):
            with self.subTest(text=text):
                code, _, err = run_cli("run", "analyst", "-", stdin=text)
                self.assertEqual(code, 2)
                self.assertIn("analyst needs input text", err)

    def test_no_input_on_tty(self):
        code, _, err = run_cli("run", "analyst")
        self.assertEqual(code, 2)

    def test_malformed_input_nul_and_replacement_chars(self):
        code, data, _ = run_json("run", "analyst", stdin="tok\x00en \ufffd\ufffd word 5\n")
        self.assertEqual(code, 0)
        self.assertEqual(data["data"]["numbers"]["count"], 1)

    def test_unicode_terms(self):
        _, data, _ = run_json("run", "analyst", stdin="Café café NAÏVE naïve 東京都 東京都 Ελλάδα\n")
        terms = dict(data["data"]["top_terms"])
        self.assertEqual(terms["café"], 2)
        self.assertEqual(terms["naïve"], 2)
        self.assertEqual(terms["東京都"], 2)
        self.assertEqual(terms["ελλάδα"], 1)

    def test_non_ascii_digits_are_not_numbers(self):
        _, data, _ = run_json("run", "analyst", stdin="٣ ٤ ٥ text\n")
        self.assertNotIn("numbers", data["data"])

    def test_counts(self):
        _, data, _ = run_json("run", "analyst", stdin="a 5 b 7\nsecond line\n")
        d = data["data"]
        self.assertEqual((d["lines"], d["words"]), (2, 6))


class AnalystNumericTest(unittest.TestCase):
    def numbers(self, text):
        code, data, err = run_json("run", "analyst", stdin=text)
        self.assertEqual(code, 0, err)
        return data

    def test_basic_stats(self):
        n = self.numbers("values 1 2 3 4\n")["data"]["numbers"]
        self.assertEqual((n["count"], n["min"], n["max"], n["mean"], n["median"]), (4, 1, 4, 2.5, 2.5))

    def test_single_number_stdev_zero(self):
        self.assertEqual(self.numbers("only 42\n")["data"]["numbers"]["stdev"], 0.0)

    def test_negative_decimal_and_negative_zero(self):
        n = self.numbers("-1.5 -0 2.25\n")["data"]["numbers"]
        self.assertEqual((n["min"], n["max"], n["count"]), (-1.5, 2.25, 3))

    def test_versions_and_identifiers_not_numbers(self):
        self.assertNotIn("numbers", self.numbers("version 1.2.3 x86 v2 abc123\n")["data"])

    def test_overflowing_literal_skipped_and_json_valid(self):
        data = self.numbers("9" * 400 + " 1 2\n")
        self.assertEqual(data["data"]["numbers"]["count"], 2)
        self.assertEqual(data["data"]["non_finite_skipped"], 1)
        self.assertIn("too large to represent", data["warnings"][0])

    def test_huge_finite_values_overflow_stats_to_null(self):
        big = "9" * 308
        data = self.numbers(f"{big} {big}\n")
        n = data["data"]["numbers"]
        self.assertEqual(n["count"], 2)
        self.assertIsNone(n["mean"])
        self.assertIn("reported as null", " ".join(data["warnings"]))
        code, out, _ = run_cli("run", "analyst", stdin=f"{big} {big}\n")
        self.assertIn("mean=n/a", out)

    def test_json_never_contains_nan_or_infinity(self):
        for text in ("9" * 400, "9" * 308 + " " + "9" * 308, "1e999 inf nan NaN Infinity"):
            with self.subTest(text=text[:20]):
                code, out, _ = run_cli("run", "analyst", "--json", stdin=text)
                json.loads(out, parse_constant=lambda c: self.fail(f"non-standard JSON {c}"))

    def test_number_cap(self):
        with mock.patch.object(analyst_mod, "MAX_NUMBERS", 5):
            data = self.numbers(" ".join(str(i) for i in range(10)))
        self.assertEqual(data["data"]["numbers"]["count"], 5)
        self.assertTrue(data["data"]["numbers_truncated"])

    def test_repeatable(self):
        outs = {run_cli("run", "analyst", "--json", stdin="b a b c 3 1 2\n")[1] for _ in range(3)}
        self.assertEqual(len(outs), 1)


if __name__ == "__main__":
    unittest.main()
