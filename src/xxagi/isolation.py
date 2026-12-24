"""Parent side of plugin isolation: start a worker, exchange one message, clean up.

Guarantees (POSIX):
* The worker is a separate interpreter started with `-I -S -B` (no
  environment-driven imports, no site hooks, no bytecode writes), a minimal
  environment (no inherited variables, so no secrets from the
  environment), a private working directory, its own session, and stdin,
  stdout and stderr as pipes. No shell is involved; the command line is
  fixed and the only variable parts are import-path entries.
* Bounded: the request is at most `worker.MAX_REQUEST_BYTES`, the response
  at most `MAX_RESPONSE_BYTES` and, scaled by its widest possible character
  width, at most `MAX_REPLY_TEXT_BYTES` (checked before decoding), stderr
  diagnostics are capped at `MAX_DIAGNOSTIC_BYTES` (the rest is drained and dropped), and the whole
  exchange has a wall-clock deadline. Exceeding a limit kills the worker.
* The worker's process group is killed and its private directory deleted in
  every case, including timeouts, crashes and exceptions in this module.
* Responses are parsed strictly (UTF-8, no duplicate keys, no NaN, strict
  JSON limits, exact shapes). Pickle or any other code-executing format is
  never used.
"""
from __future__ import annotations

import os
import re
import selectors
import shutil
import signal
import stat as _stat
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from . import strictjson
from .plugin_config import strict_loads
from .sandbox import FILE_SIZE_LIMIT
from .worker import MAX_REQUEST_BYTES, PROTOCOL

MAX_RESPONSE_BYTES = 64 * 1024 * 1024
MAX_DIAGNOSTIC_BYTES = 64 * 1024
# Pre-parse budget: structural characters (, [ {) outside string literals.
# A valid reply holds Result.data and Result.warnings, each validated in the
# worker to <= strictjson.MAX_NODES values, plus a few hundred protocol
# values; each structural character starts at most one value. Anything above
# this is rejected before a single Python object is built for it.
MAX_REPLY_STRUCTURE = 2 * strictjson.MAX_NODES + 65_536
_DELIMITED = re.compile(r'"[^"]*"')
# Text budget (V4). CPython stores a str with 1, 2 or 4 bytes per character,
# chosen by its widest character, and a parsed string value has the width of
# its widest decoded character, which a `\uXXXX` escape can raise without any
# wide byte in the reply. The width is estimated from the raw bytes before
# decoding, conservatively (an escaped backslash followed by `u` counts as
# an escape), and `len(raw) * width` may not exceed this budget. Peak memory
# while parsing is then about twice the budget plus per-object overhead;
# see SECURITY_MODEL.md for the measured figures. This is a structural
# budget, not a strict memory ceiling: the parent sets no RLIMIT_AS.
MAX_REPLY_TEXT_BYTES = 2 * MAX_RESPONSE_BYTES
_WIDE4 = (re.compile(rb"[\xf0-\xf4]"), re.compile(rb"\\u[dD][89abAB]"))
_WIDE2 = (re.compile(rb"[\xc4-\xef]"), re.compile(rb"\\u(?!00)[0-9A-Fa-f]{4}"))
# Aggregate write limit (V5), enforced by sampling, not a filesystem quota.
# The worker's writable directories (temp storage, write_output) are walked
# from start until the worker has exited (whether or not its pipes are still
# open), and once after, together with files the worker holds with no name
# left: open regular files (unlinked, O_TMPFILE, memfd) and shared mappings
# of deleted files. Growth over the state at start is limited; the worker is
# killed when a sample exceeds a limit, so it can overshoot by what it
# writes between samples.
MAX_WRITE_BYTES = 256 * 1024 * 1024   # allocated blocks (st_blocks * 512)
MAX_WRITE_ENTRIES = 10_000            # new directory entries
MAX_BASELINE_ENTRIES = 20_000         # larger write_output directories are refused
WRITE_SAMPLE_INTERVAL = 0.02          # seconds; raised to 2x the walk time
# F5 remediation: a deleted file that the meter cannot measure is charged
# as the largest file the worker could have filled: RLIMIT_FSIZE (or the
# largest file already in a writable directory, if bigger), plus room for
# metadata blocks (extent or indirect blocks, an xattr block).
UNMEASURED_FILE_MARGIN = 1024 * 1024
# More threads than this can't be measured within a sample; the run fails.
MAX_WORKER_THREADS = 256
# The only modules a worker may be started from: the plugin worker and the
# test-runner worker (Stage 0.4). The command line is never built from input.
WORKER_MODULES = {"plugin": "xxagi.worker", "testrun": "xxagi.testrunner.worker"}
_BOOTSTRAP = "import sys; sys.path[:0] = sys.argv[1:]; from {module} import main; main()"
ERROR_KINDS = ("request", "sandbox", "import", "interface", "init", "agent_error", "exception",
               "contract")


class WorkerError(Exception):
    """The worker could not deliver a valid response."""

    def __init__(self, kind: str, message: str, diagnostics: str = ""):
        super().__init__(message)
        self.kind = kind  # unavailable | timeout | crash | protocol | cancelled
        self.message = message
        self.diagnostics = diagnostics


@dataclass
class WorkerReply:
    response: Dict[str, Any]
    diagnostics: str = ""
    enforcement: Dict[str, Any] = field(default_factory=dict)


def _kill(proc: subprocess.Popen) -> None:
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError, OSError):
        try:
            proc.kill()
        except OSError:
            pass
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:  # pragma: no cover - unkillable process
        pass


def _describe_exit(code: Optional[int]) -> str:
    if code is None:
        return "did not exit"
    if code < 0:
        try:
            name = signal.Signals(-code).name
        except ValueError:
            name = f"signal {-code}"
        hint = " (CPU limit)" if name == "SIGXCPU" else (
            " (file size limit)" if name == "SIGXFSZ" else "")
        return f"was killed by {name}{hint}"
    return f"exited with status {code}"


def exchange(request: Dict[str, Any], *, timeout: float, import_path: List[str],
             temp_dir: Optional[str] = None, watch: List[str] = (), worker: str = "plugin",
             cancel: Any = None) -> WorkerReply:
    """Run one worker for `request`. `temp_dir` is created by the caller
    (when the plugin gets temp storage) and is removed here. `watch` lists
    the worker's writable directories; their total growth is limited.
    `worker` names an entry of WORKER_MODULES. `cancel`, if given, is any
    object with a boolean `cancelled` attribute; once it is true the worker
    is killed and WorkerError("cancelled") raised (checked every 0.1 s)."""
    import json

    if worker not in WORKER_MODULES:
        raise WorkerError("unavailable", f"unknown worker {worker!r}")

    payload = json.dumps(request, ensure_ascii=False, allow_nan=False).encode("utf-8")
    if len(payload) > MAX_REQUEST_BYTES:
        raise WorkerError("unavailable", f"request exceeds {MAX_REQUEST_BYTES} bytes")
    work = tempfile.mkdtemp(prefix="xxagi-worker-")
    cmd = [sys.executable, "-I", "-S", "-B", "-X", "utf8",
           "-X", f"pycache_prefix={os.path.join(work, 'pycache')}",
           "-c", _BOOTSTRAP.format(module=WORKER_MODULES[worker]), *import_path]
    env = {"PATH": "/usr/bin:/bin", "LC_ALL": "C.UTF-8", "HOME": temp_dir or work,
           "TMPDIR": temp_dir or work}
    proc: Optional[subprocess.Popen] = None
    out = bytearray()
    err = bytearray()
    dropped = 0
    try:
        meter = None
        if watch:
            meter = _WriteMeter(list(watch))
            if meter.base_entries > MAX_BASELINE_ENTRIES:
                raise WorkerError("unavailable", f"write limit: a writable directory holds more "
                                  f"than {MAX_BASELINE_ENTRIES} entries; use a smaller output "
                                  "directory")
        try:
            proc = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                    stderr=subprocess.PIPE, cwd=work, env=env, close_fds=True,
                                    start_new_session=True)
        except OSError as exc:
            raise WorkerError("unavailable", f"worker could not start: {exc.strerror}") from None
        deadline = time.monotonic() + timeout
        sel = selectors.DefaultSelector()
        for stream in (proc.stdin, proc.stdout, proc.stderr):
            os.set_blocking(stream.fileno(), False)
        sel.register(proc.stdout, selectors.EVENT_READ, "out")
        sel.register(proc.stderr, selectors.EVENT_READ, "err")
        sel.register(proc.stdin, selectors.EVENT_WRITE, "in")
        view = memoryview(payload)
        open_reads = 2
        poll = 1.0 if cancel is None else 0.1
        while open_reads:
            _check_cancel(cancel, proc, err, dropped)
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                _kill(proc)
                raise WorkerError("timeout", f"no response within {timeout:g} s; worker killed",
                                  _diag(err, dropped))
            if meter is not None:
                if time.monotonic() >= meter.next_at:
                    try:
                        meter.check(proc.pid)
                    except WorkerError as exc:
                        _kill(proc)
                        raise WorkerError(exc.kind, exc.message, _diag(err, dropped)) from None
                wait = min(remaining, poll, max(meter.next_at - time.monotonic(), 0.0))
            else:
                wait = min(remaining, poll)
            for key, _ in sel.select(wait):
                if key.data == "in":
                    try:
                        n = os.write(proc.stdin.fileno(), view[:1 << 16])
                        view = view[n:]
                    except BlockingIOError:
                        continue
                    except BrokenPipeError:  # worker stopped reading; its reply says why
                        view = view[:0]
                    if not view:
                        sel.unregister(proc.stdin)
                        proc.stdin.close()
                    continue
                chunk = os.read(key.fileobj.fileno(), 1 << 16)
                if not chunk:
                    sel.unregister(key.fileobj)
                    open_reads -= 1
                elif key.data == "out":
                    out += chunk
                    if len(out) > MAX_RESPONSE_BYTES:
                        _kill(proc)
                        raise WorkerError("protocol", f"response exceeds {MAX_RESPONSE_BYTES} "
                                          f"bytes; worker killed", _diag(err, dropped))
                else:
                    room = MAX_DIAGNOSTIC_BYTES - len(err)
                    err += chunk[:max(room, 0)]
                    dropped += max(len(chunk) - max(room, 0), 0)
        sel.close()
        # Both pipes are closed, but the worker may still be running (it can
        # close them itself): keep sampling until it has exited.
        while True:
            _check_cancel(cancel, proc, err, dropped)
            remaining = deadline - time.monotonic()
            wait = max(remaining, 0.1) if meter is None else \
                min(max(remaining, 0.0), max(meter.next_at - time.monotonic(), 0.0))
            if cancel is not None:
                wait = min(wait, 0.1)
            try:
                code = proc.wait(timeout=max(wait, 0.001))
                break
            except subprocess.TimeoutExpired:
                pass
            if time.monotonic() >= deadline:
                _kill(proc)
                raise WorkerError("timeout", f"worker did not exit within {timeout:g} s; killed",
                                  _diag(err, dropped)) from None
            if meter is not None and time.monotonic() >= meter.next_at:
                try:
                    meter.check(proc.pid)
                except WorkerError as exc:
                    _kill(proc)
                    raise WorkerError(exc.kind, exc.message, _diag(err, dropped)) from None
        diagnostics = _diag(err, dropped)
        if meter is not None:
            try:
                meter.check(None)   # what the worker left behind
            except WorkerError as exc:
                raise WorkerError(exc.kind, exc.message, diagnostics) from None
        if code != 0:
            raise WorkerError("crash", f"worker {_describe_exit(code)} "
                              f"{'before responding' if not out else 'after responding'}", diagnostics)
        if not out:
            raise WorkerError("protocol", "worker exited without a response", diagnostics)
        response = _decode_and_parse(out, diagnostics)
        return WorkerReply(response, diagnostics, response.get("enforcement") or {})
    finally:
        if proc is not None and proc.poll() is None:
            _kill(proc)
        if proc is not None:
            for stream in (proc.stdin, proc.stdout, proc.stderr):
                try:
                    if stream and not stream.closed:
                        stream.close()
                except OSError:
                    pass
            try:
                os.killpg(proc.pid, signal.SIGKILL)  # stragglers in the session
            except OSError:
                pass
        _remove_tree(work)
        if temp_dir:
            _remove_tree(temp_dir)


_DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)


def _check_cancel(cancel: Any, proc: subprocess.Popen, err: bytearray, dropped: int) -> None:
    if cancel is not None and getattr(cancel, "cancelled", False):
        _kill(proc)
        raise WorkerError("cancelled", "cancelled; worker killed", _diag(err, dropped))


def _remove_tree(path: str) -> bool:
    """Delete a worker-writable tree. Runs after the worker's process group
    is dead; returns True when nothing is left, and never raises.

    Iterative and descriptor-relative, so neither the depth of the tree
    (no recursion, no path longer than one name) nor directories the worker
    made unreadable (chmod 000; each is made 0700 before it is opened) stop
    it. At most two directory descriptors are open at a time. Symlinks are
    removed, never followed. An entry that can't be removed (an immutable
    file, for example) leaves its directories in place, and the walk moves
    on, so it always ends."""
    try:
        return _remove_tree_fd(path)
    except Exception:   # pragma: no cover - last resort; cleanup must not fail the caller
        shutil.rmtree(path, ignore_errors=True)
        return not os.path.lexists(path)


def _remove_tree_fd(path: str) -> bool:
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return True
    if not _stat.S_ISDIR(st.st_mode):
        try:
            os.unlink(path)
        except OSError:
            return False
        return True
    try:
        os.chmod(path, 0o700)
    except OSError:
        pass
    try:
        cur = os.open(path, _DIR_FLAGS)
    except OSError:
        return False
    names: List[str] = []     # path from the root to `cur`, one name per level
    stuck = set()             # (dev, ino) of directories that could not be emptied
    try:
        while True:
            descend = None
            try:
                with os.scandir(cur) as it:
                    entries = list(it)
            except OSError:
                entries = None
            for entry in entries or ():
                try:
                    est = entry.stat(follow_symlinks=False)
                except OSError:
                    continue
                if _stat.S_ISDIR(est.st_mode):
                    if descend is None and (est.st_dev, est.st_ino) not in stuck:
                        descend = (entry.name, est)
                    continue
                try:
                    os.unlink(entry.name, dir_fd=cur)
                except OSError:
                    pass
            if descend is not None:
                name, est = descend
                try:
                    os.chmod(name, 0o700, dir_fd=cur)   # a directory (checked); fine to follow
                    child = os.open(name, _DIR_FLAGS, dir_fd=cur)
                    if os.fstat(child).st_ino != est.st_ino:   # replaced meanwhile
                        os.close(child)
                        raise OSError("changed")
                except OSError:
                    stuck.add((est.st_dev, est.st_ino))
                    continue
                os.close(cur)
                cur = child
                names.append(name)
                continue
            # `cur` holds no directory to enter: go up and remove it.
            if not names:
                os.close(cur)
                cur = -1
                try:
                    os.rmdir(path)
                except OSError:
                    return False
                return True
            here = os.fstat(cur)
            parent = os.open("..", _DIR_FLAGS, dir_fd=cur)
            os.close(cur)
            cur = parent
            name = names.pop()
            try:
                os.rmdir(name, dir_fd=cur)
            except OSError:
                stuck.add((here.st_dev, here.st_ino))
    finally:
        if cur >= 0:
            os.close(cur)


class _WriteMeter:
    """Disk use of the worker's writable directories plus the deleted files
    it still holds. Symlinks are not followed; hard links count once per
    name (overcounting is the safe direction). A directory that can't be
    read makes the measurement fail, which fails the run.

    A deleted file survives only while something references it. The worker
    can reference one through a descriptor (each thread's
    /proc/<pid>/task/<tid>/fd: measured exactly) or a memory mapping (the
    maps of a live thread). The sandbox denies the
    other ways (descriptor passing, Landlock rules; see sandbox.py). A
    mapped deleted file is measured through /proc/<pid>/map_files where
    this process may stat it (root, normally); otherwise, and whenever the
    entry can't be read or doesn't match, it is charged `file_charge`, an
    upper bound on what one file can hold. Each file (device, inode) is
    counted once, however many descriptors and mappings refer to it."""

    def __init__(self, dirs: List[str]):
        self.dirs = list(dirs)
        self.largest = 0
        try:
            self.base_bytes, self.base_entries = self._walk(MAX_BASELINE_ENTRIES, "at start",
                                                            baseline=True)
        except WorkerError as exc:   # nothing was started yet
            raise WorkerError("unavailable", exc.message.replace("; worker killed", "")) from None
        self.file_charge = max(FILE_SIZE_LIMIT, self.largest) + UNMEASURED_FILE_MARGIN
        self.next_at = 0.0

    def _walk(self, max_entries: int, when: str, baseline: bool = False):
        total = entries = 0
        stack = list(self.dirs)
        while stack:
            path = stack.pop()
            try:
                it = os.scandir(path)
            except FileNotFoundError:
                continue
            except OSError as exc:
                raise WorkerError("crash", f"write limit: cannot measure {_clip_path(path)} "
                                  f"{when} ({exc.strerror}); worker killed") from None
            with it:
                for entry in it:
                    entries += 1
                    if entries > max_entries:
                        return total, entries
                    try:
                        st = entry.stat(follow_symlinks=False)
                    except FileNotFoundError:
                        continue
                    except OSError as exc:   # e.g. a path longer than PATH_MAX
                        raise WorkerError("crash", f"write limit: cannot measure "
                                          f"{_clip_path(entry.path)} {when} ({exc.strerror}); "
                                          "worker killed") from None
                    total += st.st_blocks * 512
                    if baseline and _stat.S_ISREG(st.st_mode):
                        # A file that was already here may be larger than
                        # RLIMIT_FSIZE, and its holes can be filled through
                        # a shared mapping even after it is deleted.
                        self.largest = max(self.largest, st.st_size, st.st_blocks * 512)
                    if entry.is_dir(follow_symlinks=False):
                        stack.append(entry.path)
        return total, entries

    def _nameless(self, pid: int) -> int:
        """Deleted files the worker still holds, across every thread.

        /proc/<pid>/fd and /proc/<pid>/maps describe only the thread-group
        leader: once the main thread has exited they are empty (or, for a
        non-root parent, unreadable) while other threads keep running and
        holding files (review finding F-1). So every task under
        /proc/<pid>/task is measured: each one's descriptor table (a thread
        created without CLONE_FILES has its own, visible only there), and
        the address space, which every thread shares (the sandbox allows
        only CLONE_THREAD, which implies CLONE_VM), from a thread that
        still has it.

        A read error is excused only for a task whose own state shows it
        has finished (zombie or dead) or has released its address space
        (in do_exit, closing its files); for any other task, and whenever
        the state can't be determined, the run fails."""
        task_dir = f"/proc/{pid}/task"
        try:
            tids = os.listdir(task_dir)
        except FileNotFoundError:   # the worker has exited and been reaped
            return 0
        except OSError as exc:
            raise WorkerError("crash", f"write limit: cannot list the worker's threads "
                              f"({exc.strerror}); worker killed") from None
        if len(tids) > MAX_WORKER_THREADS:
            raise WorkerError("crash", f"write limit: the worker runs more than "
                              f"{MAX_WORKER_THREADS} threads, too many to measure; worker killed")
        total = 0
        seen: set = set()
        for tid in tids:
            if self._task_state(pid, tid) in ("gone", "dead"):
                continue
            try:
                total += self._descriptors(f"{task_dir}/{tid}/fd", seen)
            except OSError as exc:
                if self._task_state(pid, tid) in ("gone", "dead", "released"):
                    continue
                raise WorkerError("crash", f"write limit: cannot read the worker's open files "
                                  f"(thread {tid}: {exc.strerror}); worker killed") from None
        for tid in tids:
            if self._task_state(pid, tid) in ("gone", "dead", "released"):
                continue   # "unknown" is read like "live": fail closed
            try:
                with open(f"{task_dir}/{tid}/maps", "rb") as fh:
                    lines = fh.read().splitlines()
            except OSError as exc:
                if self._task_state(pid, tid) in ("gone", "dead", "released"):
                    continue
                raise WorkerError("crash", f"write limit: cannot read the worker's memory map "
                                  f"({exc.strerror}); worker killed") from None
            if not lines:
                if self._task_state(pid, tid) in ("gone", "dead", "released"):
                    continue   # its address space went away while it was being read
                raise WorkerError("crash", "write limit: a running worker thread shows no "
                                  "memory map; worker killed")
            return total + self._charge_mappings(lines, tid, seen)
        # No listed thread still has an address space: the process is exiting
        # (a new thread could only be created by one that has it).
        return total

    def _descriptors(self, fd_dir: str, seen: set) -> int:
        """Allocated size of deleted regular files open in one descriptor
        table, each file once across all tables. Raises OSError when the
        table can't be listed."""
        total = 0
        for fd in os.listdir(fd_dir):
            try:
                st = os.stat(f"{fd_dir}/{fd}")
            except FileNotFoundError:   # closed in the meantime
                continue
            except OSError:
                # Unknown what this descriptor holds: charge it as a full file.
                total += self.file_charge
                continue
            if st.st_nlink == 0 and (st.st_mode & 0o170000) == 0o100000:
                key = (os.major(st.st_dev), os.minor(st.st_dev), st.st_ino)
                if key not in seen:
                    seen.add(key)
                    total += st.st_blocks * 512
        return total

    @staticmethod
    def _task_state(pid: int, tid: str) -> str:
        """"gone" (no such task), "dead" (zombie or dead: holds neither
        files nor memory), "released" (alive but without an address space:
        in do_exit), "live", or "unknown" (treated like live by callers)."""
        try:
            with open(f"/proc/{pid}/task/{tid}/stat") as fh:
                fields = fh.read().rsplit(")", 1)[1].split()
        except (FileNotFoundError, ProcessLookupError):
            return "gone"
        except (OSError, IndexError):
            return "unknown"
        try:   # fields[0] is the state (field 3), fields[20] the vsize (field 23)
            if fields[0] in ("Z", "X", "x"):
                return "dead"
            return "released" if int(fields[20]) == 0 else "live"
        except (IndexError, ValueError):
            return "unknown"

    def _deleted_mappings(self, pid: int, seen: set) -> int:
        """Deleted files mapped by the process (through its leader's
        /proc/<pid>/maps); see _charge_mappings. Kept for callers that
        measure a single-threaded process; the worker is measured with
        _nameless, which reads the maps of a live thread."""
        with open(f"/proc/{pid}/maps", "rb") as fh:
            lines = fh.read().splitlines()
        return self._charge_mappings(lines, pid, seen)

    def _charge_mappings(self, lines: List[bytes], task: Any, seen: set) -> int:
        """Deleted files the worker still maps but no longer holds open,
        shared or private: either kind keeps the file's blocks allocated.
        Counted once per file, as its allocated size where this process can
        stat /proc/<task>/map_files (and the entry is the same file),
        otherwise as `file_charge`. Lines that can't be parsed are charged
        too. Only anonymous shared memory ("/dev/zero (deleted)", memory
        bounded by RLIMIT_AS, not disk) is left out."""
        charges: Dict[Any, int] = {}
        for line in lines:
            if not line.endswith(b" (deleted)"):
                continue
            parts = line.split(None, 5)
            if len(parts) == 6 and parts[5] == b"/dev/zero (deleted)":
                continue
            try:
                if len(parts) < 6:
                    raise ValueError
                start, end = (int(x, 16) for x in parts[0].split(b"-"))
                major, minor = (int(x, 16) for x in parts[3].split(b":"))
                key: Any = (major, minor, int(parts[4]))
            except ValueError:
                charges[("unparsed", line)] = self.file_charge
                continue
            if key in seen or key in charges:
                continue
            charges[key] = self.file_charge
            try:
                # The tid may be reused by an unrelated process by now; the
                # inode comparison below rejects any other file.
                st = os.stat(f"/proc/{task}/map_files/{start:x}-{end:x}")
            except OSError:
                continue
            if (os.major(st.st_dev), os.minor(st.st_dev), st.st_ino) == key:
                charges[key] = st.st_blocks * 512
        return sum(charges.values())

    def check(self, pid: Optional[int]) -> None:
        """Raise WorkerError when growth exceeds a limit. `pid` is the
        running worker; None means it has exited (measure what it left)."""
        try:
            self._check(pid)
        except WorkerError as exc:
            if pid is None:
                raise WorkerError(exc.kind, exc.message.replace(
                    "; worker killed", " (found after the worker exited)")) from None
            raise
        except Exception as exc:   # never let a measuring failure pass as a plugin error
            raise WorkerError("crash", f"write limit: cannot measure ({type(exc).__name__}); "
                              "worker killed" if pid is not None else
                              f"write limit: cannot measure ({type(exc).__name__})") from None

    def _check(self, pid: Optional[int]) -> None:
        started = time.monotonic()
        total, entries = self._walk(self.base_entries + MAX_WRITE_ENTRIES, "while running")
        if pid is not None:
            total += self._nameless(pid)
        grew, new = total - self.base_bytes, entries - self.base_entries
        if new > MAX_WRITE_ENTRIES:
            raise WorkerError("crash", f"write limit exceeded: more than {MAX_WRITE_ENTRIES} new "
                              "files or directories; worker killed")
        if grew > MAX_WRITE_BYTES:
            raise WorkerError("crash", f"write limit exceeded: more than {MAX_WRITE_BYTES} bytes "
                              "written in total; worker killed")
        now = time.monotonic()
        self.next_at = now + max(WRITE_SAMPLE_INTERVAL, 2 * (now - started))


def _clip_path(path: str) -> str:
    return repr(path if len(path) <= 200 else path[:80] + "..." + path[-80:])


def _diag(err: bytearray, dropped: int) -> str:
    text = bytes(err).decode("utf-8", "replace")
    return text + (f"\n[{dropped} more bytes of diagnostics dropped]" if dropped else "")


def structure_count(text: str) -> int:
    """Number of `,` `[` `{` outside JSON string literals. Linear time, C speed.

    The fast path counts every occurrence (an upper bound). Only when that
    exceeds the budget are strings removed: escape sequences first (`\\`
    pairs, then `\"`), which leaves only delimiting quotes in valid JSON,
    then each `"..."` pair. Every step is a single left-to-right pass, so
    crafted input (for example an unterminated run of `\"`) can't make it
    quadratic. More delimited strings than twice the budget is itself
    over budget (each string is a value or the key of one), which bounds
    the work of the last step. For invalid JSON the count may be wrong;
    such text is rejected by the parser anyway."""
    n = text.count(",") + text.count("[") + text.count("{")
    if n <= MAX_REPLY_STRUCTURE:
        return n
    text = text.replace("\\\\", "").replace('\\"', "")
    strings = text.count('"') // 2
    if strings > 2 * MAX_REPLY_STRUCTURE:
        # Each string is a value or a dict key (one per value), so no valid
        # reply has this many; reject without materializing them.
        return strings
    bare = _DELIMITED.sub("", text) if strings else text
    del text
    return bare.count(",") + bare.count("[") + bare.count("{")


def text_width(raw) -> int:
    """Upper bound on bytes per character of the decoded text and of any
    string parsed from it: 4, 2 or 1."""
    if any(p.search(raw) for p in _WIDE4):
        return 4
    if any(p.search(raw) for p in _WIDE2):
        return 2
    return 1


def _check_text_budget(raw, diagnostics: str) -> None:
    width = text_width(raw)
    if len(raw) * width > MAX_REPLY_TEXT_BYTES:
        raise WorkerError("protocol", f"malformed worker response: {len(raw)} bytes at "
                          f"{width} bytes per character exceed the {MAX_REPLY_TEXT_BYTES}-byte "
                          "text budget", diagnostics)


def _decode_and_parse(out: bytearray, diagnostics: str = "") -> Dict[str, Any]:
    """exchange()'s path: check the text budget, decode, release the raw
    buffer, then parse."""
    _check_text_budget(out, diagnostics)
    try:
        text = out.decode("utf-8")
    except UnicodeDecodeError:
        raise WorkerError("protocol", "malformed worker response: not UTF-8", diagnostics) from None
    out.clear()  # the bytes aren't needed once decoded
    return _parse_text(text, diagnostics)


def parse_response(raw: bytes, diagnostics: str = "") -> Dict[str, Any]:
    """Decode and shape-check one worker response. Raises WorkerError."""
    _check_text_budget(raw, diagnostics)
    try:
        text = bytes(raw).decode("utf-8")
    except UnicodeDecodeError:
        raise WorkerError("protocol", "malformed worker response: not UTF-8", diagnostics) from None
    return _parse_text(text, diagnostics)


def _parse_text(text: str, diagnostics: str) -> Dict[str, Any]:
    def bad(msg: str) -> WorkerError:
        return WorkerError("protocol", f"malformed worker response: {msg}", diagnostics)

    if structure_count(text) > MAX_REPLY_STRUCTURE:
        raise bad(f"more than {MAX_REPLY_STRUCTURE} JSON values")
    try:
        obj = strict_loads(text)
    except (ValueError, RecursionError) as exc:
        raise bad(strictjson.clip(str(exc), 200)) from None
    if type(obj) is not dict or obj.get("protocol") != PROTOCOL or type(obj.get("ok")) is not bool:
        raise bad("missing protocol version or ok flag")
    enforcement = obj.get("enforcement")
    if enforcement is not None and type(enforcement) is not dict:
        raise bad("enforcement must be an object")
    try:
        strictjson.check(enforcement, root="enforcement",
                         max_bytes=min(64 * 1024, strictjson.MAX_JSON_BYTES))
    except strictjson.StrictJSONError as exc:
        raise bad(strictjson.clip(str(exc), 300)) from None
    if obj["ok"]:
        keys = set(obj) - {"protocol", "ok", "enforcement"}
        if keys == {"describe"}:
            try:
                strictjson.check(obj["describe"], root="describe",
                                 max_bytes=min(1 << 20, strictjson.MAX_JSON_BYTES))
            except strictjson.StrictJSONError as exc:
                raise bad(strictjson.clip(str(exc), 300)) from None
        elif keys == {"result"}:
            r = obj["result"]
            if type(r) is not dict or set(r) != {"output", "data", "ok", "warnings"}:
                raise bad("result must have exactly output, data, ok and warnings")
            # Deep validation of the values is validate_result()'s job.
        else:
            raise bad("expected exactly one of describe or result")
    else:
        e = obj.get("error")
        if (set(obj) != {"protocol", "ok", "enforcement", "error"} or type(e) is not dict
                or set(e) != {"kind", "message"} or e["kind"] not in ERROR_KINDS
                or type(e["message"]) is not str):
            raise bad("invalid error object")
        # Plugin text is clipped in the worker; this is a safety net only.
        e["message"] = strictjson.clip(e["message"], 4 * strictjson.MAX_MESSAGE_CHARS)
    return obj
