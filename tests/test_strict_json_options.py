"""Stage 0.2.2.1 regression tests for bounded JSON formatting and exact sizes."""
import json
import unittest

import helpers  # noqa: F401  (puts src/ on sys.path, like the other modules)
from xxagi import strictjson
from xxagi.strictjson import StrictJSONError, check, dumps


class EncoderOptionValidationTest(unittest.TestCase):
    def test_valid_indent_forms(self):
        value = {"a": [1, {"b": "x"}]}
        for indent in (None, 0, 2, 8, "", "  ", "\t", " \n"):
            with self.subTest(indent=indent):
                rendered = dumps(value, indent=indent)
                self.assertEqual(json.loads(rendered), value)

    def test_rejects_non_ascii_indent(self):
        for indent in ("é", "東", "😀"):
            with self.subTest(indent=indent), self.assertRaises(ValueError):
                dumps({"x": 1}, indent=indent)

    def test_rejects_non_json_whitespace_indent(self):
        for indent in ("\x00", "x", "\v", "\f"):
            with self.subTest(indent=repr(indent)), self.assertRaises(ValueError):
                dumps({"x": 1}, indent=indent)

    def test_rejects_excessive_indent_before_encoder(self):
        for indent in (9, 2_000_000, " " * 9, " " * 2_000_000):
            with self.subTest(indent_type=type(indent).__name__), self.assertRaises(ValueError):
                dumps({"x": 1}, indent=indent)

    def test_indent_type_is_exact(self):
        for indent in (True, 2.0, [], object()):
            with self.subTest(indent_type=type(indent).__name__), self.assertRaises(TypeError):
                dumps({"x": 1}, indent=indent)

    def test_valid_separator_forms(self):
        value = {"a": [1, 2], "b": {"c": True}}
        for separators in ((",", ":"), (", ", ": "), (",\n", ":\t")):
            with self.subTest(separators=separators):
                rendered = dumps(value, separators=separators)
                self.assertEqual(json.loads(rendered), value)

    def test_rejects_invalid_separator_shape_and_types(self):
        for separators in ([",", ":"], (",",), (",", ":", "x"), (1, ":"), (",", None)):
            with self.subTest(separators=separators), self.assertRaises(TypeError):
                dumps({"x": 1}, separators=separators)

    def test_rejects_invalid_separator_contents(self):
        for separators in (("x,", ":"), (",x", ":"), (",", "x:"), (",", ":x"),
                           ("," + " " * 20, ":"), (",", ":" + " " * 20)):
            with self.subTest(separators=separators), self.assertRaises(ValueError):
                dumps({"x": 1}, separators=separators)

    def test_sort_keys_requires_exact_bool(self):
        for value in (1, 0, "true", None, object()):
            with self.subTest(value_type=type(value).__name__), self.assertRaises(TypeError):
                dumps({"x": 1}, sort_keys=value)
        self.assertEqual(json.loads(dumps({"b": 1, "a": 2}, sort_keys=True)), {"a": 2, "b": 1})

    def test_skipkeys_cannot_silently_drop_data(self):
        with self.assertRaises(ValueError):
            dumps({"x": 1}, skipkeys=True)
        self.assertEqual(json.loads(dumps({"x": 1}, skipkeys=False)), {"x": 1})

    def test_max_bytes_requires_positive_exact_int(self):
        for value in (True, False, 1.0, "100", None):
            if value is None:
                continue  # None selects the documented default.
            with self.subTest(value=value), self.assertRaises(TypeError):
                dumps({"x": 1}, max_bytes=value)
            with self.subTest(check_value=value), self.assertRaises(TypeError):
                check({"x": 1}, max_bytes=value)
        for value in (0, -1):
            with self.subTest(value=value), self.assertRaises(ValueError):
                dumps({"x": 1}, max_bytes=value)
            with self.subTest(check_value=value), self.assertRaises(ValueError):
                check({"x": 1}, max_bytes=value)

    def test_max_bytes_cannot_raise_global_ceiling(self):
        too_large = strictjson.MAX_JSON_BYTES + 1
        with self.assertRaises(ValueError):
            dumps({"x": 1}, max_bytes=too_large)
        with self.assertRaises(ValueError):
            check({"x": 1}, max_bytes=too_large)


class ExactIntegerAccountingTest(unittest.TestCase):
    def test_exact_decimal_digit_counts(self):
        cases = ((0, 1), (1, 1), (-1, 2), (9, 1), (10, 2), (99, 2),
                 (100, 3), (-100, 4), (10**15, 16), (-(10**15), 17))
        for value, expected in cases:
            with self.subTest(value=value):
                self.assertEqual(strictjson._int_decimal_digits(value), expected)
                self.assertEqual(check(value), expected)

    def test_exact_size_at_integer_boundaries(self):
        check(10**15, max_bytes=16)
        with self.assertRaises(StrictJSONError):
            check(10**15, max_bytes=15)
        check(-(10**15), max_bytes=17)
        with self.assertRaises(StrictJSONError):
            check(-(10**15), max_bytes=16)

    def test_aggregate_integer_size_is_exact(self):
        values = [10] * 1000
        with self.assertRaises(StrictJSONError) as cm:
            check(values, max_bytes=2500)
        self.assertIn("JSON size exceeds the 2500-byte limit", str(cm.exception))
        self.assertEqual(check(values, max_bytes=3001), 3001)

    def test_integer_digit_count_near_bit_limit(self):
        value = 1 << (strictjson.MAX_INT_BITS - 1)
        digits = strictjson._int_decimal_digits(value)
        self.assertGreater(digits, 1200)
        self.assertEqual(check(value), digits)

    def test_negative_integer_sign_is_counted(self):
        self.assertEqual(check(-10), 3)
        self.assertEqual(check([-10, 10]), 8)


if __name__ == "__main__":
    unittest.main()
