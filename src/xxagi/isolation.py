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
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from . import strictjson
from .plugin_config import strict_loads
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
# while it runs and once after it exits, together with regular files the
# worker holds open with no name left (unlinked, O_TMPFILE, memfd). Growth
# over the state at start is limited; the worker is killed when a sample
# exceeds a limit, so it can overshoot by what it writes between samples.
MAX_WRITE_BYTES = 256 * 1024 * 1024   # allocated blocks (st_blocks * 512)
MAX_WRITE_ENTRIES = 10_000            # new directory entries
MAX_BASELINE_ENTRIES = 20_000         # larger write_output directories are refused
WRITE_SAMPLE_INTERVAL = 0.02          # seconds; raised to 2x the walk time
_BOOTSTRAP = "import sys; sys.path[:0] = sys.argv[1:]; from xxagi.worker import main; main()"
ERROR_KINDS = ("request", "sandbox", "import", "interface", "init", "agent_error", "exception",
               "contract")


class WorkerError(Exception):
    """The worker could not deliver a valid response."""

    def __init__(self, kind: str, message: str, diagnostics: str = ""):
        super().__init__(message)
        self.kind = kind  # unavailable | timeout | crash | protocol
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
             temp_dir: Optional[str] = None, watch: List[str] = ()) -> WorkerReply:
    """Run one worker for `request`. `temp_dir` is created by the caller
    (when the plugin gets temp storage) and is removed here. `watch` lists
    the worker's writable directories; their total growth is limited."""
    import json

    payload = json.dumps(request, ensure_ascii=False, allow_nan=False).encode("utf-8")
    if len(payload) > MAX_REQUEST_BYTES:
        raise WorkerError("unavailable", f"request exceeds {MAX_REQUEST_BYTES} bytes")
    work = tempfile.mkdtemp(prefix="xxagi-worker-")
    cmd = [sys.executable, "-I", "-S", "-B", "-X", "utf8",
           "-X", f"pycache_prefix={os.path.join(work, 'pycache')}", "-c", _BOOTSTRAP, *import_path]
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
        while open_reads:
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
                wait = min(remaining, 1.0, max(meter.next_at - time.monotonic(), 0.0))
            else:
                wait = min(remaining, 1.0)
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
        try:
            code = proc.wait(timeout=max(deadline - time.monotonic(), 0.1))
        except subprocess.TimeoutExpired:
            _kill(proc)
            raise WorkerError("timeout", f"worker did not exit within {timeout:g} s; killed",
                              _diag(err, dropped)) from None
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


def _remove_tree(path: str) -> None:
    """Delete a worker-writable tree, including directories the worker made
    unreadable (chmod 000). Runs after the worker's process group is dead."""
    shutil.rmtree(path, ignore_errors=True)
    if not os.path.lexists(path) or os.path.islink(path):
        return
    try:
        os.chmod(path, 0o700)
    except OSError:
        pass
    for top, dirs, _ in os.walk(path):   # top-down: fix each directory before entering it
        for name in dirs:
            sub = os.path.join(top, name)
            try:
                if not os.path.islink(sub):
                    os.chmod(sub, 0o700)
            except OSError:
                pass
    shutil.rmtree(path, ignore_errors=True)


class _WriteMeter:
    """Disk use of the worker's writable directories plus its nameless open
    files. Symlinks are not followed; hard links count once per name
    (overcounting is the safe direction). A directory that can't be read
    makes the measurement fail, which fails the run."""

    def __init__(self, dirs: List[str]):
        self.dirs = list(dirs)
        try:
            self.base_bytes, self.base_entries = self._walk(MAX_BASELINE_ENTRIES, "at start")
        except WorkerError as exc:   # nothing was started yet
            raise WorkerError("unavailable", exc.message.replace("; worker killed", "")) from None
        self.next_at = 0.0

    def _walk(self, max_entries: int, when: str):
        total = entries = 0
        stack = list(self.dirs)
        while stack:
            path = stack.pop()
            try:
                it = os.scandir(path)
            except FileNotFoundError:
                continue
            except OSError as exc:
                raise WorkerError("crash", f"write limit: cannot measure {path!r} {when} "
                                  f"({exc.strerror}); worker killed") from None
            with it:
                for entry in it:
                    entries += 1
                    if entries > max_entries:
                        return total, entries
                    try:
                        st = entry.stat(follow_symlinks=False)
                    except FileNotFoundError:
                        continue
                    total += st.st_blocks * 512
                    if entry.is_dir(follow_symlinks=False):
                        stack.append(entry.path)
        return total, entries

    @staticmethod
    def _nameless(pid: int) -> int:
        fd_dir = f"/proc/{pid}/fd"
        try:
            fds = os.listdir(fd_dir)
        except FileNotFoundError:   # the worker has exited
            return 0
        except OSError as exc:
            # Once an exiting process has released its address space, the
            # kernel makes /proc/<pid>/fd root-owned until it is reaped; its
            # files are being closed. Any other refusal (for example a
            # worker that made itself non-dumpable) fails the run.
            if _WriteMeter._exiting(pid):
                return 0
            raise WorkerError("crash", f"write limit: cannot read the worker's open files "
                              f"({exc.strerror}); worker killed") from None
        total = 0
        for fd in fds:
            try:
                st = os.stat(f"{fd_dir}/{fd}")
            except OSError:
                continue
            if st.st_nlink == 0 and (st.st_mode & 0o170000) == 0o100000:
                total += st.st_blocks * 512
        return total

    @staticmethod
    def _exiting(pid: int) -> bool:
        try:
            with open(f"/proc/{pid}/stat") as fh:
                fields = fh.read().rsplit(")", 1)[1].split()
        except FileNotFoundError:
            return True
        except (OSError, IndexError):
            return False
        try:   # fields[0] is the state (field 3), fields[20] the vsize (field 23)
            return fields[0] in ("Z", "X", "x") or int(fields[20]) == 0
        except (IndexError, ValueError):
            return False

    def check(self, pid: Optional[int]) -> None:
        """Raise WorkerError when growth exceeds a limit."""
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
