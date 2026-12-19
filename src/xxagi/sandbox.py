"""Restrictions applied inside a plugin worker before plugin code is imported.

Runs in the worker process only (see worker.py). Two layers:

1. Resource limits (POSIX `setrlimit`, soft = hard so they can't be raised
   again): CPU seconds, address space, open files, file size (0 unless a
   write capability is granted), no core dumps, and no new processes
   (`RLIMIT_NPROC` = 0; the kernel ignores this one for root).

2. Landlock (Linux >= 5.13, unprivileged), via `ctypes` system calls:
   * filesystem: read-only access to the Python installation, the import
     path given by the parent and system library directories; read access
     to --root only with `read_root`; write access only to the private temp
     directory (`temp_storage`) and the approved output directory
     (`write_output`); execute access nowhere, so `execve` fails everywhere;
   * network (ABI >= 4): TCP bind denied, TCP connect denied except to the
     approved ports (`network`);
   * scoping (ABI >= 6): no signals to, and no abstract-UNIX-socket
     connections to, processes outside the sandbox (including the CLI);
   * any Landlock domain also blocks ptrace of processes outside it.

Not covered (documented in SECURITY_MODEL.md): UDP and other non-TCP
sockets, pathname UNIX sockets, reading any file under the import path,
time, CPU cache side channels, and everything on kernels without Landlock.
This is a containment layer for code the user chose to trust. It is not a
guarantee against a determined attacker with a kernel exploit.
"""
from __future__ import annotations

import ctypes
import os
import sys
from typing import Any, Dict, List, Optional, Sequence

# --- Landlock UAPI (include/uapi/linux/landlock.h); syscall numbers are the
# same on every architecture that has Landlock.
_SYS_CREATE, _SYS_ADD_RULE, _SYS_RESTRICT = 444, 445, 446
_CREATE_RULESET_VERSION = 1
_RULE_PATH_BENEATH, _RULE_NET_PORT = 1, 2
_PR_SET_NO_NEW_PRIVS = 38

FS_EXECUTE, FS_WRITE_FILE, FS_READ_FILE, FS_READ_DIR = 1 << 0, 1 << 1, 1 << 2, 1 << 3
FS_REMOVE_DIR, FS_REMOVE_FILE, FS_MAKE_CHAR, FS_MAKE_DIR = 1 << 4, 1 << 5, 1 << 6, 1 << 7
FS_MAKE_REG, FS_MAKE_SOCK, FS_MAKE_FIFO, FS_MAKE_BLOCK = 1 << 8, 1 << 9, 1 << 10, 1 << 11
FS_MAKE_SYM, FS_REFER, FS_TRUNCATE, FS_IOCTL_DEV = 1 << 12, 1 << 13, 1 << 14, 1 << 15
NET_BIND_TCP, NET_CONNECT_TCP = 1 << 0, 1 << 1
SCOPE_ABSTRACT_UNIX_SOCKET, SCOPE_SIGNAL = 1 << 0, 1 << 1

_FILE_RIGHTS = FS_EXECUTE | FS_WRITE_FILE | FS_READ_FILE | FS_TRUNCATE | FS_IOCTL_DEV

# Read-only system locations needed by the interpreter (shared libraries,
# locale and time zone data). They hold no user data.
SYSTEM_READ_PATHS = ("/usr/lib", "/usr/lib64", "/lib", "/lib64", "/usr/local/lib",
                     "/usr/share/zoneinfo", "/usr/lib/locale", "/etc/ld.so.cache",
                     "/etc/localtime")


class _RulesetAttr(ctypes.Structure):
    _fields_ = [("handled_access_fs", ctypes.c_uint64), ("handled_access_net", ctypes.c_uint64),
                ("scoped", ctypes.c_uint64)]


class _PathBeneathAttr(ctypes.Structure):
    _pack_ = 1
    _fields_ = [("allowed_access", ctypes.c_uint64), ("parent_fd", ctypes.c_int32)]


class _NetPortAttr(ctypes.Structure):
    _fields_ = [("allowed_access", ctypes.c_uint64), ("port", ctypes.c_uint64)]


class SandboxError(Exception):
    """Required isolation could not be established."""


def _libc() -> Any:
    libc = ctypes.CDLL(None, use_errno=True)
    libc.syscall.restype = ctypes.c_long
    return libc


def landlock_abi() -> int:
    """Landlock ABI version offered by the kernel, 0 if unavailable."""
    if not sys.platform.startswith("linux"):
        return 0
    try:
        abi = _libc().syscall(_SYS_CREATE, None, ctypes.c_size_t(0),
                              ctypes.c_uint32(_CREATE_RULESET_VERSION))
    except (OSError, AttributeError):
        return 0
    return int(abi) if abi > 0 else 0


def _handled_fs(abi: int) -> int:
    rights = (1 << 13) - 1  # ABI 1: EXECUTE .. MAKE_SYM
    if abi >= 2:
        rights |= FS_REFER
    if abi >= 3:
        rights |= FS_TRUNCATE
    if abi >= 5:
        rights |= FS_IOCTL_DEV
    return rights


def apply_rlimits(cpu_seconds: int, memory_bytes: int, allow_file_writes: bool) -> Dict[str, Any]:
    import resource

    def lower(res: int, value: int) -> None:
        _, hard = resource.getrlimit(res)
        if hard != resource.RLIM_INFINITY:
            value = min(value, hard)
        resource.setrlimit(res, (value, value))

    lower(resource.RLIMIT_CPU, cpu_seconds)
    lower(resource.RLIMIT_AS, memory_bytes)
    lower(resource.RLIMIT_NOFILE, 64)
    lower(resource.RLIMIT_CORE, 0)
    lower(resource.RLIMIT_FSIZE, 64 * 1024 * 1024 if allow_file_writes else 0)
    if hasattr(resource, "RLIMIT_NPROC"):
        lower(resource.RLIMIT_NPROC, 0)
    return {"cpu_seconds": cpu_seconds, "memory_bytes": memory_bytes, "open_files": 64,
            "file_size_bytes": 64 * 1024 * 1024 if allow_file_writes else 0,
            "processes": 0, "processes_enforced": os.geteuid() != 0}


def apply_landlock(read_paths: Sequence[str], write_paths: Sequence[str],
                   network_ports: Optional[Sequence[int]]) -> Dict[str, Any]:
    """Restrict this process with Landlock. Returns what is enforced.

    `network_ports=None` means no network at all; a list allows TCP connect
    to exactly those ports. Raises SandboxError if Landlock is present but
    a step fails (a partial sandbox is never reported as a full one).
    """
    abi = landlock_abi()
    report: Dict[str, Any] = {"landlock_abi": abi, "filesystem": False, "network": False,
                              "scoped": False, "skipped_paths": 0}
    if abi < 1:
        return report
    libc = _libc()
    attr = _RulesetAttr(_handled_fs(abi), NET_BIND_TCP | NET_CONNECT_TCP if abi >= 4 else 0,
                        SCOPE_SIGNAL | SCOPE_ABSTRACT_UNIX_SOCKET if abi >= 6 else 0)
    size = 8 if abi < 4 else (16 if abi < 6 else 24)
    ruleset = libc.syscall(_SYS_CREATE, ctypes.byref(attr), ctypes.c_size_t(size), ctypes.c_uint32(0))
    if ruleset < 0:
        raise SandboxError(f"landlock_create_ruleset failed: {os.strerror(ctypes.get_errno())}")
    try:
        handled = _handled_fs(abi)
        read_rights = FS_READ_FILE | FS_READ_DIR
        write_rights = (handled & ~(FS_EXECUTE | FS_MAKE_CHAR | FS_MAKE_BLOCK | FS_MAKE_FIFO
                                    | FS_MAKE_SOCK | FS_IOCTL_DEV))
        rules: List[tuple] = [(p, read_rights) for p in read_paths]
        rules += [(p, write_rights) for p in write_paths]
        rules.append(("/dev/null", FS_READ_FILE | FS_WRITE_FILE))
        for path, rights in rules:
            try:
                fd = os.open(path, os.O_PATH | os.O_CLOEXEC)
            except OSError:
                report["skipped_paths"] += 1  # absent on this system
                continue
            try:
                import stat as _stat

                if not _stat.S_ISDIR(os.fstat(fd).st_mode):
                    rights &= _FILE_RIGHTS
                rule = _PathBeneathAttr(rights & handled, fd)
                rc = libc.syscall(_SYS_ADD_RULE, ctypes.c_int(ruleset),
                                  ctypes.c_int(_RULE_PATH_BENEATH), ctypes.byref(rule),
                                  ctypes.c_uint32(0))
                if rc < 0:
                    raise SandboxError(f"landlock_add_rule failed: {os.strerror(ctypes.get_errno())}")
            finally:
                os.close(fd)
        if abi >= 4:
            for port in network_ports or ():
                rule = _NetPortAttr(NET_CONNECT_TCP, port)
                rc = libc.syscall(_SYS_ADD_RULE, ctypes.c_int(ruleset), ctypes.c_int(_RULE_NET_PORT),
                                  ctypes.byref(rule), ctypes.c_uint32(0))
                if rc < 0:
                    raise SandboxError(f"landlock_add_rule (port) failed: "
                                       f"{os.strerror(ctypes.get_errno())}")
        if libc.prctl(_PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0:
            raise SandboxError(f"prctl(NO_NEW_PRIVS) failed: {os.strerror(ctypes.get_errno())}")
        if libc.syscall(_SYS_RESTRICT, ctypes.c_int(ruleset), ctypes.c_uint32(0)) < 0:
            raise SandboxError(f"landlock_restrict_self failed: {os.strerror(ctypes.get_errno())}")
    finally:
        os.close(ruleset)
    report.update(filesystem=True, network=abi >= 4, scoped=abi >= 6)
    return report
