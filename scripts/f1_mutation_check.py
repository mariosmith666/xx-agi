"""Mutation check for the F-1 remediation (thread-aware write meter).

Same method as scripts/f5_mutation_check.py: each mutant reverts or weakens
one control in a scratch copy; the F-1 and F5 tests must then fail. The
unmutated copy must pass.

Usage (from the repository root): python3 scripts/f1_mutation_check.py
Exit status 0 only when the control passes and every mutant is killed.
"""
import os, sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import f5_mutation_check as harness  # noqa: E402

ISO = "src/xxagi/isolation.py"
harness.MUTANTS = [
    ("only the main thread measured (d1bf01e behaviour)", ISO,
     "            tids = os.listdir(task_dir)\n", "            tids = [str(pid)]\n"),
    ("any read error on a thread's table excused", ISO,
     "                if self._task_state(pid, tid) in (\"gone\", \"dead\", \"released\"):\n"
     "                    continue\n                raise WorkerError(\"crash\", f\"write limit: cannot "
     "read the worker's open files \"\n",
     "                if True:\n"
     "                    continue\n                raise WorkerError(\"crash\", f\"write limit: cannot "
     "read the worker's open files \"\n"),
    ("unknown thread state skipped for mappings (fails open)", ISO,
     "            if self._task_state(pid, tid) in (\"gone\", \"dead\", \"released\"):\n"
     "                continue   # \"unknown\"",
     "            if self._task_state(pid, tid) != \"live\":\n                continue   # \"unknown\""),
    ("empty memory map of a running thread accepted", ISO,
     "                raise WorkerError(\"crash\", \"write limit: a running worker thread shows no \"\n"
     "                                  \"memory map; worker killed\")\n",
     "                continue\n"),
    ("thread limit removed", ISO,
     "        if len(tids) > MAX_WORKER_THREADS:\n", "        if False:\n"),
    ("unlistable threads treated as exited", ISO,
     "            raise WorkerError(\"crash\", f\"write limit: cannot list the worker's threads \"\n"
     "                              f\"({exc.strerror}); worker killed\") from None\n",
     "            return 0\n"),
    ("tables of exiting threads skipped even when readable", ISO,
     "            if self._task_state(pid, tid) in (\"gone\", \"dead\"):\n                continue\n",
     "            if self._task_state(pid, tid) in (\"gone\", \"dead\", \"released\"):\n                continue\n"),
    ("unreadable thread state taken as finished", ISO,
     "        except (OSError, IndexError):\n            return \"unknown\"\n",
     "        except (OSError, IndexError):\n            return \"dead\"\n"),
    ("memory map read through the leader (d1bf01e behaviour)", ISO,
     "                with open(f\"{task_dir}/{tid}/maps\", \"rb\") as fh:\n",
     "                with open(f\"/proc/{pid}/maps\", \"rb\") as fh:\n"),
    ("released address space not recognised", ISO,
     "            return \"released\" if int(fields[20]) == 0 else \"live\"\n",
     "            return \"live\"\n"),
]
harness.TESTS = ["test_f1_thread_meter", "test_f5_remediation"]

if __name__ == "__main__":
    sys.exit(harness.main())
