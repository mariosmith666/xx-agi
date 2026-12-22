"""Mutation check for the F5 remediation controls.

Each mutant reverts or weakens one control in a scratch copy of the
repository; the F5 tests (tests/test_f5_remediation.py and the meter tests
of tests/test_sandbox_closure.py) must then fail. A mutant that survives
means a control isn't actually tested. The unmutated copy must pass.

Usage (from the repository root): python3 scripts/f5_mutation_check.py
Exit status 0 only when the control passes and every mutant is killed.
"""
import os, shutil, subprocess, sys, tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ISO, SBX = "src/xxagi/isolation.py", "src/xxagi/sandbox.py"
MUTANTS = [
    ("private mappings skipped (0.3.2 behaviour)", ISO,
     "            if key in seen or key in charges:\n",
     "            if key in seen or key in charges or b\"s\" not in parts[1]:\n"),
    ("mapped length charged instead of the bound (0.3.2 behaviour)", ISO,
     "            charges[key] = self.file_charge\n            try:",
     "            charges[key] = end - start\n            try:"),
    ("unparseable deleted lines skipped", ISO,
     "                charges[(\"unparsed\", line)] = self.file_charge\n", "                pass\n"),
    ("descriptor-held files counted again through mappings", ISO,
     "            if key in seen or key in charges:\n", "            if key in charges:\n"),
    ("map_files stat trusted without checking the inode", ISO,
     "            if (os.major(st.st_dev), os.minor(st.st_dev), st.st_ino) == key:\n",
     "            if True:\n"),
    ("large existing files ignored in the bound", ISO,
     "        self.file_charge = max(FILE_SIZE_LIMIT, self.largest) + UNMEASURED_FILE_MARGIN\n",
     "        self.file_charge = FILE_SIZE_LIMIT + UNMEASURED_FILE_MARGIN\n"),
    ("metadata margin removed", ISO,
     "UNMEASURED_FILE_MARGIN = 1024 * 1024\n", "UNMEASURED_FILE_MARGIN = 0\n"),
    ("unreadable descriptors skipped", ISO,
     "                total += self.file_charge\n                continue\n",
     "                continue\n"),
    ("/dev/zero exclusion matched by suffix", ISO,
     "parts[5] == b\"/dev/zero (deleted)\"", "parts[5].endswith(b\"/dev/zero (deleted)\")"),
    ("sendmsg/sendmmsg allowed (descriptor passing)", SBX,
     "\"keyctl\", \"sendmsg\", \"sendmmsg\", ", "\"keyctl\", "),
    ("Landlock calls allowed", SBX,
     "\"landlock_create_ruleset\",\n                  \"landlock_add_rule\", \"landlock_restrict_self\")",
     ")"),
    ("fallocate allowed in every mode", SBX,
     "        (_JEQ, allow, \"eopnotsupp\", 0),\n", "        (_JEQ, allow, allow, 0),\n"),
]
TESTS = ["test_f5_remediation", "test_sandbox_closure.MeterMessageTest"]


def run(copy):
    proc = subprocess.run([sys.executable, "-m", "unittest", *TESTS], cwd=os.path.join(copy, "tests"),
                          stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=900)
    tail = proc.stdout.decode("utf-8", "replace").strip().splitlines()[-1:]
    return proc.returncode == 0, tail[0] if tail else ""


def main():
    work = tempfile.mkdtemp(prefix="xxagi-mut-")
    ok = True
    try:
        base = os.path.join(work, "repo")
        shutil.copytree(ROOT, base, ignore=shutil.ignore_patterns(".git", "__pycache__", "build",
                                                                  "*.egg-info"))
        passed, tail = run(base)
        print(f"control (unmutated): {'PASS' if passed else 'FAIL'} ({tail})", flush=True)
        ok &= passed
        for i, (name, rel, old, new) in enumerate(MUTANTS, 1):
            copy = os.path.join(work, f"m{i}")
            shutil.copytree(base, copy)
            path = os.path.join(copy, rel)
            with open(path) as fh:
                text = fh.read()
            if text.count(old) != 1:
                print(f"mutant {i}: {name}: PATTERN NOT FOUND ({text.count(old)} matches)")
                ok = False
                continue
            with open(path, "w") as fh:
                fh.write(text.replace(old, new))
            passed, tail = run(copy)
            print(f"mutant {i}: {name}: {'SURVIVED' if passed else 'killed'} ({tail})", flush=True)
            ok &= not passed
            shutil.rmtree(copy)
    finally:
        shutil.rmtree(work, ignore_errors=True)
    print("MUTATION CHECK " + ("PASSED" if ok else "FAILED"))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
