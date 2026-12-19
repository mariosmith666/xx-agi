import errno
import json
import os
import unittest
from unittest import mock

from helpers import CAN_SYMLINK, IS_ROOT, POSIX, TempDirTest, run_cli, run_json

from xxagi import fs
from xxagi.sanitize import safe_text

needs_symlink = unittest.skipUnless(CAN_SYMLINK, "symlinks not supported here")


class SymlinkTest(TempDirTest):
    def setUp(self):
        super().setUp()
        self.root = self.mkdir("root")
        self.outside = self.mkdir("outside")
        self.secret = self.write("outside/secret.txt", "token SECRET\n")
        self.write("root/a.txt", "token visible\n")

    def search(self, *extra, term="token"):
        return run_json("run", "researcher", term, "--root", self.root, *extra)

    @needs_symlink
    def test_file_symlink_not_followed_by_default(self):
        os.symlink(self.secret, os.path.join(self.root, "link.txt"))
        code, data, err = self.search()
        self.assertEqual(code, 0)
        self.assertNotIn("SECRET", json.dumps(data))
        self.assertEqual(data["data"]["skipped"]["symlink"], 1)
        self.assertIn("1 symlink(s) not followed", err)

    @needs_symlink
    def test_internal_file_symlink_followed_with_inside(self):
        os.symlink(os.path.join(self.root, "a.txt"), os.path.join(self.root, "alias.txt"))
        code, data, _ = self.search("-o", "symlinks=inside")
        self.assertEqual(code, 0)
        self.assertEqual(sorted(h["path"] for h in data["data"]["hits"]), ["a.txt", "alias.txt"])

    @needs_symlink
    def test_file_symlink_escaping_root_refused(self):
        os.symlink(self.secret, os.path.join(self.root, "escape.txt"))
        code, data, err = self.search("-o", "symlinks=inside")
        self.assertEqual(code, 0)
        self.assertNotIn("SECRET", json.dumps(data))
        self.assertEqual(data["data"]["skipped"]["symlink_outside_root"], 1)
        self.assertIn("refused 1 symlink(s) resolving outside the root: escape.txt", err)

    @needs_symlink
    def test_relative_dotdot_symlink_refused(self):
        os.symlink(os.path.join("..", "outside", "secret.txt"), os.path.join(self.root, "rel.txt"))
        _, data, _ = self.search("-o", "symlinks=inside")
        self.assertNotIn("SECRET", json.dumps(data))
        self.assertEqual(data["data"]["skipped"]["symlink_outside_root"], 1)

    @needs_symlink
    def test_dir_symlink_escaping_root_refused(self):
        os.symlink(self.outside, os.path.join(self.root, "outdir"))
        for mode in ("skip", "inside"):
            with self.subTest(mode=mode):
                _, data, _ = self.search("-o", f"symlinks={mode}")
                self.assertNotIn("SECRET", json.dumps(data))

    @needs_symlink
    def test_dir_symlink_inside_followed(self):
        self.write("root/real/b.txt", "token deep\n")
        os.symlink(os.path.join(self.root, "real"), os.path.join(self.root, "zlink"))
        _, data, _ = self.search("-o", "symlinks=inside", term="deep")
        # The real directory is scanned first, so the alias is a loop and skipped.
        self.assertEqual([h["path"] for h in data["data"]["hits"]], [os.path.join("real", "b.txt")])
        self.assertEqual(data["data"]["skipped"].get("symlink_loop"), 1)

    @needs_symlink
    def test_symlink_loop_terminates(self):
        os.symlink(self.root, os.path.join(self.root, "loop"))
        os.symlink(os.path.join(self.root, "loop"), os.path.join(self.root, "loop2"))
        code, data, _ = self.search("-o", "symlinks=inside")
        self.assertEqual(code, 0)
        self.assertEqual([h["path"] for h in data["data"]["hits"]], ["a.txt"])

    @needs_symlink
    def test_dangling_symlink(self):
        os.symlink(os.path.join(self.root, "missing"), os.path.join(self.root, "dangling"))
        code, data, _ = self.search("-o", "symlinks=inside")
        self.assertEqual(code, 0)
        self.assertEqual(data["data"]["errors_total"], 1)
        self.assertEqual(data["data"]["errors"][0]["path"], "dangling")

    @needs_symlink
    def test_root_given_as_symlink_is_resolved(self):
        link_root = os.path.join(self.tmp, "rootlink")
        os.symlink(self.root, link_root)
        code, data, _ = run_json("run", "researcher", "token", "--root", link_root)
        self.assertEqual((code, data["data"]["hits"][0]["path"]), (0, "a.txt"))

    @needs_symlink
    @unittest.skipUnless(hasattr(os, "O_NOFOLLOW"), "needs O_NOFOLLOW")
    def test_file_swapped_for_symlink_after_discovery_is_not_followed(self):
        victim = os.path.join(self.root, "a.txt")
        real_iter = fs.iter_files

        def racing_iter(root, report, symlinks="skip"):
            for rel, path in real_iter(root, report, symlinks):
                if path == victim:  # attacker swaps the file between discovery and open
                    os.remove(victim)
                    os.symlink(self.secret, victim)
                yield rel, path

        with mock.patch.object(fs, "iter_files", racing_iter):
            code, data, err = self.search()
        self.assertEqual(code, 1)
        self.assertNotIn("SECRET", json.dumps(data))
        self.assertIn("could not be read", err)

    @needs_symlink
    @unittest.skipUnless(fs.HAS_POST_OPEN_CHECK, "post-open check needs /proc/self/fd (Linux)")
    def test_directory_swapped_for_symlink_is_refused(self):
        self.write("root/sub/secret.txt", "token decoy\n")
        sub = os.path.join(self.root, "sub")
        real_iter = fs.iter_files

        def racing_iter(root, report, symlinks="skip"):
            for rel, path in real_iter(root, report, symlinks):
                if path == os.path.join(sub, "secret.txt"):  # swap the parent dir
                    os.rename(sub, sub + ".old")
                    os.symlink(self.outside, sub)
                yield rel, path

        with mock.patch.object(fs, "iter_files", racing_iter):
            code, data, err = self.search()
        self.assertNotIn("SECRET", json.dumps(data))
        self.assertIn("resolved outside the search root", json.dumps(data["data"]["errors"]))
        self.assertIn("refused 1 symlink(s) resolving outside the root", err)

    @unittest.skipUnless(fs.HAS_POST_OPEN_CHECK, "post-open check needs /proc/self/fd (Linux)")
    def test_read_text_refuses_file_outside_root(self):
        with self.assertRaises(fs.OutsideRoot):
            fs.read_text(self.secret, root_real=self.root)
        self.assertEqual(fs.read_text(os.path.join(self.root, "a.txt"), root_real=self.root),
                         "token visible\n")

    def test_invalid_symlink_policy_rejected(self):
        code, _, err = run_cli("run", "researcher", "token", "--root", self.root, "-o", "symlinks=all")
        self.assertEqual(code, 2)
        self.assertIn("must be one of skip, inside", err)


class PathBoundaryTest(unittest.TestCase):
    def test_is_within(self):
        root = os.path.realpath(os.sep + "srv")
        self.assertTrue(fs.is_within(root, root))
        self.assertTrue(fs.is_within(os.path.join(root, "a", "b"), root))
        self.assertFalse(fs.is_within(root + "2", root))  # prefix is not containment
        self.assertFalse(fs.is_within(os.path.dirname(root), root))


class PermissionTest(TempDirTest):
    def setUp(self):
        super().setUp()
        self.write("ok.txt", "token fine\n")
        self.locked = self.write("locked.txt", "token hidden\n")
        self.write("sub/inner.txt", "token inner\n")

    def test_unreadable_file_reported_not_fatal(self):
        real_open = os.open

        def fake_open(path, flags, *a):
            if path == self.locked:
                raise PermissionError(errno.EACCES, "Permission denied", path)
            return real_open(path, flags, *a)

        with mock.patch.object(fs.os, "open", fake_open):
            code, data, err = run_json("run", "researcher", "token", "--root", self.tmp)
        self.assertEqual(code, 0)
        self.assertEqual(data["data"]["errors"],
                         [{"path": "locked.txt", "error": "PermissionError: Permission denied"}])
        self.assertIn("1 path(s) could not be read", err)
        self.assertEqual(len(data["data"]["hits"]), 2)

    def test_unreadable_directory_reported(self):
        real_scandir = os.scandir
        sub = os.path.join(self.tmp, "sub")

        def fake_scandir(path):
            if path == sub:
                raise PermissionError(errno.EACCES, "Permission denied", path)
            return real_scandir(path)

        with mock.patch.object(fs.os, "scandir", fake_scandir):
            code, data, _ = run_json("run", "researcher", "token", "--root", self.tmp)
        self.assertEqual(code, 0)
        self.assertEqual(data["data"]["errors"][0]["path"], "sub")

    def test_file_vanishing_before_read(self):
        real_read = fs.read_text

        def vanish(path, *a, **kw):
            if path == self.locked:
                os.remove(path)
            return real_read(path, *a, **kw)

        with mock.patch.object(fs, "read_text", vanish):
            code, data, _ = run_json("run", "researcher", "token", "--root", self.tmp)
        self.assertEqual(code, 0)
        self.assertEqual(data["data"]["errors"][0]["error"],
                         "FileNotFoundError: No such file or directory")

    def test_error_list_is_capped(self):
        with mock.patch.object(fs, "read_text", side_effect=PermissionError(13, "denied")):
            for i in range(fs.MAX_RECORDED_ERRORS + 5):
                self.write(f"many/f{i:03}.txt", "x")
            _, data, _ = run_json("run", "researcher", "token", "--root", self.tmp)
        self.assertEqual(len(data["data"]["errors"]), fs.MAX_RECORDED_ERRORS)
        self.assertEqual(data["data"]["errors_total"], fs.MAX_RECORDED_ERRORS + 8)

    @unittest.skipIf(IS_ROOT or not POSIX, "root bypasses file permissions")
    def test_real_chmod_000(self):
        os.chmod(self.locked, 0)
        os.chmod(os.path.join(self.tmp, "sub"), 0)
        self.addCleanup(os.chmod, self.locked, 0o644)
        code, data, _ = run_json("run", "researcher", "token", "--root", self.tmp)
        self.assertEqual(code, 0)
        self.assertEqual(sorted(e["path"] for e in data["data"]["errors"]), ["locked.txt", "sub"])
        self.assertEqual([h["path"] for h in data["data"]["hits"]], ["ok.txt"])


@unittest.skipUnless(POSIX and hasattr(os, "mkfifo"), "needs POSIX FIFOs")
class SpecialFileTest(TempDirTest):
    def test_fifo_is_skipped_not_blocking(self):
        os.mkfifo(os.path.join(self.tmp, "pipe"))
        self.write("a.txt", "token\n")
        code, data, _ = run_json("run", "researcher", "token", "--root", self.tmp)
        self.assertEqual((code, data["data"]["skipped"]["special_file"]), (0, 1))

    def test_read_text_refuses_fifo_directly(self):
        path = os.path.join(self.tmp, "pipe")
        os.mkfifo(path)
        with self.assertRaises(fs.SkipFile) as cm:
            fs.read_text(path)
        self.assertEqual(cm.exception.reason, "special_file")


class UnusualNameAndContentTest(TempDirTest):
    def test_names_with_spaces_unicode_and_dashes(self):
        for rel in ("with space.txt", "ünïcødé.txt", "-dash.txt", "東京.txt"):
            self.write(rel, "token\n")
        code, data, _ = run_json("run", "researcher", "token", "--root", self.tmp)
        self.assertEqual(code, 0)
        self.assertEqual(len(data["data"]["hits"]), 4)

    @unittest.skipUnless(POSIX, "control characters not allowed in Windows names")
    def test_control_characters_in_names_escaped(self):
        self.write("evil\nname\x1b[31m.txt", "token\n")
        code, out, _ = run_cli("run", "researcher", "token", "--root", self.tmp)
        self.assertEqual(code, 0)
        self.assertNotIn("\x1b", out)
        self.assertEqual(out, "evil\\x0aname\\x1b[31m.txt:1: token\n")

    @unittest.skipUnless(POSIX and os.uname().sysname == "Linux", "needs bytes filenames")
    def test_undecodable_filename_bytes(self):
        with open(os.path.join(os.fsencode(self.tmp), b"bad\xffname.txt"), "w") as fh:
            fh.write("token\n")
        code, out, _ = run_cli("run", "researcher", "token", "--root", self.tmp)
        self.assertEqual(code, 0)
        self.assertEqual(out, "bad\\udcffname.txt:1: token\n")
        code, data, _ = run_json("run", "researcher", "token", "--root", self.tmp)
        out.encode("utf-8")  # must be printable on a strict UTF-8 terminal

    def test_terminal_escapes_and_bidi_in_content_escaped(self):
        self.write("a.txt", "token \x1b]0;pwned\x07 \u202egnp.exe\n")
        _, out, _ = run_cli("run", "researcher", "token", "--root", self.tmp)
        self.assertNotIn("\x1b", out)
        self.assertNotIn("\u202e", out)
        self.assertIn("\\x1b]0;pwned\\x07 \\u202egnp.exe", out)

    def test_safe_text_keeps_tabs_and_printables(self):
        self.assertEqual(safe_text("a\tb ü 東"), "a\tb ü 東")
        self.assertEqual(safe_text("a\tb", allow_tab=False), "a\\x09b")
        self.assertEqual(safe_text("\x7f\x9b"), "\\x7f\\x9b")


if __name__ == "__main__":
    unittest.main()
