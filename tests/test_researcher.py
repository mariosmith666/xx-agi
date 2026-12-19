import os
import unittest

from helpers import TempDirTest, run_cli, run_json

from xxagi.agent import AgentError, Context
from xxagi.agents.researcher import LIMIT_MAX, Researcher


class ResearcherLimitTest(TempDirTest):
    def setUp(self):
        super().setUp()
        self.write("a.txt", "token one\ntoken two\ntoken three\n")

    def search(self, *extra):
        return run_cli("run", "researcher", "token", "--root", self.tmp, *extra)

    def test_zero_limit_rejected(self):
        code, out, err = self.search("-o", "limit=0")
        self.assertEqual((code, out), (2, ""))
        self.assertIn("between 1 and 10000, got 0", err)

    def test_negative_limit_rejected(self):
        code, out, err = self.search("-o", "limit=-1")
        self.assertEqual((code, out), (2, ""))
        self.assertIn("got -1", err)

    def test_limit_above_max_rejected(self):
        code, _, err = self.search("-o", f"limit={LIMIT_MAX + 1}")
        self.assertEqual(code, 2)
        self.assertIn(f"between 1 and {LIMIT_MAX}", err)

    def test_malformed_limits_rejected(self):
        for raw in ("abc", "", "1.5", " 5", "5 ", "1e3", "0x10", "٣", "9" * 19, "--1"):
            with self.subTest(raw=raw):
                code, out, err = self.search("-o", f"limit={raw}")
                self.assertEqual((code, out), (2, ""))
                self.assertIn("option limit: expected an integer", err)

    def test_limit_one_and_plus_sign(self):
        for raw in ("1", "+1", "01"):
            with self.subTest(raw=raw):
                code, data, _ = run_json("run", "researcher", "token", "--root", self.tmp,
                                         "-o", f"limit={raw}")
                self.assertEqual(code, 0)
                self.assertEqual(len(data["data"]["hits"]), 1)
                self.assertTrue(data["data"]["truncated"])

    def test_limit_not_truncated_when_enough(self):
        code, data, _ = run_json("run", "researcher", "token", "--root", self.tmp, "-o", "limit=3")
        self.assertEqual(code, 0)
        self.assertEqual(len(data["data"]["hits"]), 3)
        # Exactly `limit` hits: we stop at the limit, so truncated is reported True.
        self.assertTrue(data["data"]["truncated"])
        code, data, _ = run_json("run", "researcher", "token", "--root", self.tmp, "-o", "limit=4")
        self.assertFalse(data["data"]["truncated"])

    def test_maximum_limit_enforced_exactly(self):
        self.write("many.txt", "token\n" * (LIMIT_MAX + 5))
        code, data, _ = run_json("run", "researcher", "token", "--root", self.tmp,
                                 "-o", f"limit={LIMIT_MAX}")
        self.assertEqual(code, 0)
        self.assertEqual(len(data["data"]["hits"]), LIMIT_MAX)
        self.assertTrue(data["data"]["truncated"])

    def test_default_limit_is_50(self):
        self.write("many.txt", "token\n" * 60)
        _, data, _ = run_json("run", "researcher", "token", "--root", self.tmp)
        self.assertEqual((len(data["data"]["hits"]), data["data"]["limit"]), (50, 50))


class ResearcherDirectApiTest(TempDirTest):
    """Agents called from Python (not the CLI) must validate options too."""

    def setUp(self):
        super().setUp()
        self.write("a.txt", "token\n")

    def test_invalid_limit_values(self):
        for value in (-5, 0, LIMIT_MAX + 1, True, 1.5, None, "abc"):
            with self.subTest(value=value):
                with self.assertRaises(AgentError):
                    Researcher().run("token", Context(root=self.tmp, options={"limit": value}))

    def test_string_limit_accepted(self):
        r = Researcher().run("token", Context(root=self.tmp, options={"limit": "7"}))
        self.assertEqual(r.data["limit"], 7)

    def test_defaults_without_options(self):
        r = Researcher().run("token", Context(root=self.tmp))
        self.assertEqual((r.ok, r.data["limit"]), (True, 50))


class ResearcherInputTest(TempDirTest):
    def test_empty_search_terms(self):
        for task in ("", "   ", "\n\t"):
            with self.subTest(task=task):
                code, _, err = run_cli("run", "researcher", task, "--root", self.tmp)
                self.assertEqual(code, 2)
                self.assertIn("at least one search term", err)

    def test_too_many_terms(self):
        code, _, err = run_cli("run", "researcher", *[f"t{i}" for i in range(33)], "--root", self.tmp)
        self.assertEqual(code, 2)
        self.assertIn("at most 32", err)

    def test_missing_directory(self):
        code, _, err = run_cli("run", "researcher", "x", "--root", os.path.join(self.tmp, "nope"))
        self.assertEqual(code, 2)
        self.assertIn("not a directory", err)

    def test_root_is_a_file(self):
        path = self.write("f.txt", "x\n")
        code, _, err = run_cli("run", "researcher", "x", "--root", path)
        self.assertEqual(code, 2)
        self.assertIn("not a directory", err)

    def test_all_terms_required_case_insensitive(self):
        self.write("a.txt", "Alpha BETA\nalpha only\nSTRASSE beta\n")
        _, data, _ = run_json("run", "researcher", "alpha", "beta", "--root", self.tmp)
        self.assertEqual([h["line"] for h in data["data"]["hits"]], [1])
        _, data, _ = run_json("run", "researcher", "straße", "--root", self.tmp)
        self.assertEqual([h["line"] for h in data["data"]["hits"]], [3])

    def test_no_hits_exit_1(self):
        self.write("a.txt", "nothing\n")
        code, out, err = run_cli("run", "researcher", "absent", "--root", self.tmp)
        self.assertEqual((code, out), (1, ""))
        self.assertIn("researcher produced no result", err)


class ResearcherFileTypesTest(TempDirTest):
    def test_binary_file_skipped(self):
        self.write("blob.bin", b"token\x00\x01\x02", mode="wb")
        self.write("a.txt", "token\n")
        _, data, _ = run_json("run", "researcher", "token", "--root", self.tmp)
        self.assertEqual([h["path"] for h in data["data"]["hits"]], ["a.txt"])
        self.assertEqual(data["data"]["skipped"].get("binary"), 1)

    def test_large_file_skipped(self):
        with open(os.path.join(self.tmp, "big.txt"), "wb") as fh:
            fh.write(b"token\n")
            fh.truncate(2_000_001)
        _, data, _ = run_json("run", "researcher", "token", "--root", self.tmp)
        self.assertEqual(data["data"]["skipped"].get("too_large"), 1)
        self.assertEqual(data["data"]["hits"], [])

    def test_file_at_size_limit_is_read(self):
        body = b"token\n" + b"a" * (2_000_000 - 6)
        self.write("edge.txt", body, mode="wb")
        self.assertEqual(os.path.getsize(os.path.join(self.tmp, "edge.txt")), 2_000_000)
        code, data, _ = run_json("run", "researcher", "token", "--root", self.tmp)
        self.assertEqual((code, data["data"]["files_scanned"]), (0, 1))

    def test_empty_file(self):
        self.write("empty.txt", "")
        code, data, _ = run_json("run", "researcher", "token", "--root", self.tmp)
        self.assertEqual((code, data["data"]["files_scanned"]), (1, 1))

    def test_invalid_utf8_content_replaced(self):
        self.write("bad.txt", b"token \xff\xfe end\n", mode="wb")
        code, data, _ = run_json("run", "researcher", "token", "--root", self.tmp)
        self.assertEqual(code, 0)
        self.assertIn("\ufffd", data["data"]["hits"][0]["text"])

    def test_crlf_and_cr_line_numbers(self):
        self.write("crlf.txt", b"a\r\ntoken x\r\nb\rtoken y\n", mode="wb")
        _, data, _ = run_json("run", "researcher", "token", "--root", self.tmp)
        self.assertEqual([(h["line"], h["text"]) for h in data["data"]["hits"]],
                         [(2, "token x"), (4, "token y")])

    def test_long_line_truncated(self):
        self.write("long.txt", "token " + "z" * 1000 + "\n")
        _, data, _ = run_json("run", "researcher", "token", "--root", self.tmp)
        self.assertEqual(len(data["data"]["hits"][0]["text"]), 300)

    def test_excluded_directories(self):
        for d in (".git", "node_modules", "__pycache__", ".venv"):
            self.write(f"{d}/x.txt", "token\n")
        self.write("src/x.txt", "token\n")
        _, data, _ = run_json("run", "researcher", "token", "--root", self.tmp)
        self.assertEqual([h["path"] for h in data["data"]["hits"]], [os.path.join("src", "x.txt")])
        self.assertEqual(data["data"]["skipped"]["excluded_dir"], 4)

    def test_deterministic_order(self):
        for rel in ("b.txt", "a.txt", "sub/c.txt", "sub/a.txt", "z/a.txt"):
            self.write(rel, "token\n")
        _, data, _ = run_json("run", "researcher", "token", "--root", self.tmp)
        self.assertEqual([h["path"] for h in data["data"]["hits"]],
                         ["a.txt", "b.txt", os.path.join("sub", "a.txt"),
                          os.path.join("sub", "c.txt"), os.path.join("z", "a.txt")])


if __name__ == "__main__":
    unittest.main()
