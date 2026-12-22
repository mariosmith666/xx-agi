"""Restrictions applied inside a plugin worker before plugin code is imported.

Runs in the worker process only (see worker.py), in this order:

1. Resource limits (POSIX `setrlimit`, soft = hard): CPU seconds, address
   space, open files, file size (0 unless a write capability is granted),
   no core dumps. Where the seccomp filter (step 5) is unavailable,
   `RLIMIT_NPROC` = 0 as a fallback against new processes (it also stops
   threads, and UID 0 is exempt from it). Where seccomp is available, step 5
   denies process creation for every UID and threads keep working.

2. Capabilities (Linux x86_64): every capability is dropped from the
   bounding, ambient, effective, permitted and inheritable sets, and the
   result is verified with `capget`. Without `CAP_SYS_RESOURCE` even UID 0
   can't raise the hard limits from step 1.

3. `PR_SET_NO_NEW_PRIVS`.

4. Landlock (Linux >= 5.13, unprivileged), via `ctypes` system calls:
   * filesystem: read-only access to a derived runtime allowlist (see
     `runtime_read_paths`), the import path given by the parent and, with
     `read_root`, --root; write access only to the private temp directory
     (`temp_storage`) and the approved output directory (`write_output`);
     execute access nowhere;
   * network (ABI >= 4): TCP bind denied, TCP connect denied except to the
     approved ports (`network`);
   * scoping (ABI >= 6): no signals to, and no abstract-UNIX-socket
     connections to, processes outside the sandbox;
   * any Landlock domain also blocks ptrace of processes outside it.

5. seccomp-BPF (Linux x86_64 only; see `_seccomp_program`): `socket` only for
   TCP over IPv4/IPv6 and only with the `network` capability; `socketpair`
   only for AF_UNIX stream pairs; no io_uring; no fork, vfork or
   non-thread clone; no x32 or foreign-ABI system calls.

Not covered (documented in SECURITY_MODEL.md): reading files on the plugin
import path, time and CPU side channels, kernel bugs, and anything on
systems without Landlock and seccomp (macOS, Windows, other architectures).
This is a containment layer for code the user chose to trust. It is not a
guarantee against a determined attacker with a kernel exploit.
"""
from __future__ import annotations

import ctypes
import os
import re
import struct
import sys
from typing import Any, Dict, List, Optional, Sequence, Tuple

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

# Optional read-only data: used if present, reported by name if absent.
# /dev/urandom (os.urandom falls back to it on some builds, e.g. the uv
# CPython 3.9/3.10 builds tested), time zone data (time.localtime,
# zoneinfo), the C.UTF-8 locale on glibc older than 2.35, and the dynamic
# loader cache (dlopen by soname).
OPTIONAL_READ_PATHS = ("/dev/urandom", "/etc/ld.so.cache", "/etc/localtime", "/usr/share/zoneinfo",
                       "/usr/lib/locale/C.utf8", "/usr/lib/locale/C.UTF-8")

_SHARED_OBJECT_RE = re.compile(r"\.so(\.[0-9]+)*$")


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


def _err(what: str) -> SandboxError:
    return SandboxError(f"{what} failed: {os.strerror(ctypes.get_errno())}")


def _x86_64_linux() -> bool:
    return (sys.platform.startswith("linux") and os.uname().machine == "x86_64"
            and struct.calcsize("P") == 8)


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


# ------------------------------------------------------------------ rlimits
# Largest file a worker may write (RLIMIT_FSIZE). The parent's write meter
# relies on it: with fallocate limited to mode 0 (see the seccomp filter),
# no file the worker creates can hold more data blocks than this.
FILE_SIZE_LIMIT = 64 * 1024 * 1024


def apply_rlimits(cpu_seconds: int, memory_bytes: int, allow_file_writes: bool,
                  nproc_fallback: bool = True) -> Dict[str, Any]:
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
    lower(resource.RLIMIT_FSIZE, FILE_SIZE_LIMIT if allow_file_writes else 0)
    nproc = nproc_fallback and hasattr(resource, "RLIMIT_NPROC")
    if nproc:
        lower(resource.RLIMIT_NPROC, 0)
    return {"cpu_seconds": cpu_seconds, "memory_bytes": memory_bytes, "open_files": 64,
            "file_size_bytes": FILE_SIZE_LIMIT if allow_file_writes else 0,
            "nproc_zero": nproc, "nproc_applies": nproc and os.geteuid() != 0}


# ------------------------------------------------------------- capabilities
_PR_CAPBSET_READ, _PR_CAPBSET_DROP, _PR_CAP_AMBIENT, _PR_CAP_AMBIENT_CLEAR_ALL = 23, 24, 47, 4
_CAP_VERSION_3 = 0x20080522
_SYS_CAPGET, _SYS_CAPSET = 125, 126  # x86_64


class _CapHeader(ctypes.Structure):
    _fields_ = [("version", ctypes.c_uint32), ("pid", ctypes.c_int)]


class _CapData(ctypes.Structure):
    _fields_ = [("effective", ctypes.c_uint32), ("permitted", ctypes.c_uint32),
                ("inheritable", ctypes.c_uint32)]


def _last_cap() -> int:
    try:
        with open("/proc/sys/kernel/cap_last_cap") as fh:
            return int(fh.read())
    except (OSError, ValueError):
        return 63


def capability_sets() -> Dict[str, int]:
    """Effective, permitted, inheritable and bounding sets of this process."""
    libc = _libc()
    hdr, data = _CapHeader(_CAP_VERSION_3, 0), (_CapData * 2)()
    if libc.syscall(_SYS_CAPGET, ctypes.byref(hdr), ctypes.byref(data)) != 0:
        raise _err("capget")

    def combine(field: str) -> int:
        return getattr(data[0], field) | (getattr(data[1], field) << 32)

    bounding = 0
    for cap in range(_last_cap() + 1):
        if libc.prctl(_PR_CAPBSET_READ, cap, 0, 0, 0) == 1:
            bounding |= 1 << cap
    return {"effective": combine("effective"), "permitted": combine("permitted"),
            "inheritable": combine("inheritable"), "bounding": bounding}


def drop_capabilities() -> Dict[str, Any]:
    """Drop every capability, then verify. Raises SandboxError on failure.

    The bounding set can be cleared only with CAP_SETPCAP (UID 0 has it).
    For other users it is left as it is, which is harmless: they hold no
    capabilities, and no-new-privileges (set next) stops execve from
    granting any. Only implemented for x86_64 Linux (system call numbers).
    """
    if not _x86_64_linux():
        return {"capabilities_dropped": False, "euid": os.geteuid()}
    libc = _libc()
    for cap in range(_last_cap() + 1):
        if libc.prctl(_PR_CAPBSET_READ, cap, 0, 0, 0) == 1:
            if libc.prctl(_PR_CAPBSET_DROP, cap, 0, 0, 0) != 0 and os.geteuid() == 0:
                raise _err(f"dropping capability {cap} from the bounding set")
    libc.prctl(_PR_CAP_AMBIENT, _PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0)  # EINVAL before Linux 4.3
    hdr, data = _CapHeader(_CAP_VERSION_3, 0), (_CapData * 2)()
    if libc.syscall(_SYS_CAPSET, ctypes.byref(hdr), ctypes.byref(data)) != 0:
        raise _err("capset")
    sets = capability_sets()
    if sets["effective"] or sets["permitted"] or sets["inheritable"]:
        raise SandboxError(f"capabilities remain after dropping: {sets}")
    if os.geteuid() == 0 and sets["bounding"]:
        raise SandboxError("capability bounding set not empty for UID 0")
    return {"capabilities_dropped": True, "euid": os.geteuid(),
            "bounding_set_empty": sets["bounding"] == 0}


def set_no_new_privs() -> None:
    if sys.platform.startswith("linux") and _libc().prctl(_PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0:
        raise _err("prctl(NO_NEW_PRIVS)")


# --------------------------------------------------- runtime read allowlist
def runtime_read_paths(import_path: Sequence[str]) -> Tuple[List[str], List[str]]:
    """Locations the worker's interpreter needs after Landlock is applied.

    Returns (required, optional). Required paths are derived from this
    process, never from installation prefixes:
      * the interpreter's own module path when started with `-I -S`
        (sys.path minus the plugin import path): the standard library and
        lib-dynload; entries that don't exist (pythonXY.zip) aren't used by
        the interpreter either;
      * the directory of every shared object mapped into this process
        (libc, the loader, libpython, loaded extension modules), so that
        extension modules imported later can load their libraries;
      * the xxagi package directory.
    A required location that can't be determined is an error, never skipped.
    Optional paths (OPTIONAL_READ_PATHS) are returned as they are;
    apply_landlock reports the absent ones by name.
    """
    import json  # stdlib, never frozen: locates the standard library directory

    stdlib = os.path.dirname(os.path.dirname(os.path.realpath(json.__file__)))
    given = {os.path.realpath(p) for p in import_path}
    required = set()
    for p in sys.path:
        real = os.path.realpath(p)
        if real not in given and os.path.exists(real):
            required.add(real)
    if stdlib not in required and stdlib not in given:
        raise SandboxError(f"standard library directory {stdlib} is not on the interpreter path")
    try:
        with open("/proc/self/maps") as fh:
            maps = fh.read()
    except OSError as exc:
        raise SandboxError(f"cannot read /proc/self/maps to find shared-library directories: "
                           f"{exc.strerror}") from None
    found = False
    for line in maps.splitlines():
        parts = line.split(None, 5)
        if len(parts) == 6 and parts[5].startswith("/") and _SHARED_OBJECT_RE.search(parts[5]):
            required.add(os.path.dirname(os.path.realpath(parts[5])))
            found = True
    if not found:
        raise SandboxError("no shared libraries found in /proc/self/maps")
    required.add(os.path.dirname(os.path.realpath(__file__)))
    return sorted(required), list(OPTIONAL_READ_PATHS)


# ------------------------------------------------------------------ Landlock
def apply_landlock(read_paths: Sequence[str], write_paths: Sequence[str],
                   network_ports: Optional[Sequence[int]],
                   optional_read_paths: Sequence[str] = (),
                   list_paths: Sequence[str] = ()) -> Dict[str, Any]:
    """Restrict this process with Landlock. Returns what is enforced.

    `network_ports=None` means no network at all; a list allows TCP connect
    to exactly those ports. Every path in `read_paths` and `write_paths` is
    required: a missing one raises SandboxError (never silently skipped).
    Paths in `optional_read_paths` that are missing are listed in
    `optional_absent`. Directories in `list_paths` may be listed (names of
    entries beneath them) but nothing in them read, unless another rule
    allows it; they are required too. Raises SandboxError if Landlock is present but a step
    fails (a partial sandbox is never reported as a full one).
    """
    abi = landlock_abi()
    report: Dict[str, Any] = {"landlock_abi": abi, "filesystem": False, "network": False,
                              "scoped": False, "read_rules": 0, "list_rules": 0,
                              "optional_absent": []}
    if abi < 1:
        return report
    libc = _libc()
    attr = _RulesetAttr(_handled_fs(abi), NET_BIND_TCP | NET_CONNECT_TCP if abi >= 4 else 0,
                        SCOPE_SIGNAL | SCOPE_ABSTRACT_UNIX_SOCKET if abi >= 6 else 0)
    size = 8 if abi < 4 else (16 if abi < 6 else 24)
    ruleset = libc.syscall(_SYS_CREATE, ctypes.byref(attr), ctypes.c_size_t(size), ctypes.c_uint32(0))
    if ruleset < 0:
        raise _err("landlock_create_ruleset")
    try:
        import stat as _stat

        handled = _handled_fs(abi)
        read_rights = FS_READ_FILE | FS_READ_DIR
        write_rights = (handled & ~(FS_EXECUTE | FS_MAKE_CHAR | FS_MAKE_BLOCK | FS_MAKE_FIFO
                                    | FS_MAKE_SOCK | FS_IOCTL_DEV))
        rules: List[tuple] = [(p, read_rights, True) for p in read_paths]
        rules += [(p, read_rights, False) for p in optional_read_paths]
        rules += [(p, FS_READ_DIR, True) for p in list_paths]
        rules += [(p, write_rights, True) for p in write_paths]
        rules.append(("/dev/null", FS_READ_FILE | FS_WRITE_FILE, True))
        for path, rights, required in rules:
            try:
                fd = os.open(path, os.O_PATH | os.O_CLOEXEC)
            except OSError as exc:
                if required:
                    raise SandboxError(f"required path {path!r} unavailable: {exc.strerror}") from None
                report["optional_absent"].append(path)
                continue
            try:
                if not _stat.S_ISDIR(os.fstat(fd).st_mode):
                    rights &= _FILE_RIGHTS
                    if not rights & handled:   # a listing rule on a non-directory grants nothing
                        continue
                rule = _PathBeneathAttr(rights & handled, fd)
                if libc.syscall(_SYS_ADD_RULE, ctypes.c_int(ruleset), ctypes.c_int(_RULE_PATH_BENEATH),
                                ctypes.byref(rule), ctypes.c_uint32(0)) < 0:
                    raise _err(f"landlock_add_rule({path!r})")
                if rights & FS_READ_FILE:
                    report["read_rules"] += 1
                elif rights == FS_READ_DIR:
                    report["list_rules"] += 1
            finally:
                os.close(fd)
        if abi >= 4:
            for port in network_ports or ():
                rule = _NetPortAttr(NET_CONNECT_TCP, port)
                if libc.syscall(_SYS_ADD_RULE, ctypes.c_int(ruleset), ctypes.c_int(_RULE_NET_PORT),
                                ctypes.byref(rule), ctypes.c_uint32(0)) < 0:
                    raise _err("landlock_add_rule (port)")
        set_no_new_privs()
        if libc.syscall(_SYS_RESTRICT, ctypes.c_int(ruleset), ctypes.c_uint32(0)) < 0:
            raise _err("landlock_restrict_self")
    finally:
        os.close(ruleset)
    report.update(filesystem=True, network=abi >= 4, scoped=abi >= 6)
    return report


# ------------------------------------------------------------------ seccomp
_AUDIT_ARCH_X86_64 = 0xC000003E
_X32_SYSCALL_BIT = 0x40000000
# x86_64 system call numbers (arch/x86/entry/syscalls/syscall_64.tbl).
_NR = {"ioctl": 16, "accept": 43, "socket": 41, "listen": 50, "socketpair": 53, "clone": 56,
       "fork": 57, "vfork": 58, "kill": 62, "fcntl": 72, "rt_sigqueueinfo": 129, "tkill": 200,
       "tgkill": 234, "unshare": 272, "accept4": 288, "rt_tgsigqueueinfo": 297, "setns": 308,
       "pidfd_send_signal": 424, "io_uring_setup": 425, "io_uring_enter": 426,
       "io_uring_register": 427, "pidfd_open": 434, "clone3": 435, "pidfd_getfd": 438,
       # Stage 0.3.2 closure: calls that act on another process by pid.
       "ptrace": 101, "setpriority": 141, "sched_setparam": 142, "sched_setscheduler": 144,
       "sched_setaffinity": 203, "ioprio_set": 251, "migrate_pages": 256, "move_pages": 279,
       "perf_event_open": 298, "prlimit64": 302, "process_vm_readv": 310,
       "process_vm_writev": 311, "kcmp": 312, "sched_setattr": 314, "process_madvise": 440,
       "process_mrelease": 448,
       # Kernel objects shared by every process of the user (or system), which
       # Landlock does not mediate: System V IPC, POSIX message queues, keyrings.
       "shmget": 29, "shmat": 30, "shmctl": 31, "semget": 64, "semop": 65, "semctl": 66,
       "shmdt": 67, "msgget": 68, "msgsnd": 69, "msgrcv": 70, "msgctl": 71, "semtimedop": 220,
       "mq_open": 240, "mq_unlink": 241, "mq_timedsend": 242, "mq_timedreceive": 243,
       "mq_notify": 244, "mq_getsetattr": 245, "add_key": 248, "request_key": 249,
       "keyctl": 250,
       # F5 remediation: ways to keep a deleted file's blocks allocated that
       # neither /proc/<pid>/fd nor /proc/<pid>/maps shows: a descriptor in
       # flight in a socket (SCM_RIGHTS, only sent with sendmsg/sendmmsg),
       # and Landlock rules, whose rulesets and domains hold the inode.
       # fallocate is checked by mode: FALLOC_FL_KEEP_SIZE allocates blocks
       # past the end of a file, which RLIMIT_FSIZE doesn't limit.
       "sendmsg": 46, "sendmmsg": 307, "landlock_create_ruleset": 444,
       "landlock_add_rule": 445, "landlock_restrict_self": 446, "fallocate": 285}
# Always denied: other-process access (also refused by Landlock's ptrace
# scoping; denied here too so the rule doesn't depend on it), process
# creation, io_uring, the shared IPC and keyring objects, and (F5
# remediation) descriptor passing and new Landlock rulesets.
_ALWAYS_DENIED = ("listen", "accept", "accept4", "io_uring_setup", "io_uring_enter",
                  "io_uring_register", "fork", "vfork", "unshare", "setns", "tkill",
                  "pidfd_open", "pidfd_send_signal", "pidfd_getfd", "ptrace",
                  "process_vm_readv", "process_vm_writev", "kcmp", "migrate_pages",
                  "move_pages", "perf_event_open", "process_madvise", "process_mrelease",
                  "shmget", "shmat", "shmctl", "semget", "semop", "semctl", "shmdt", "msgget",
                  "msgsnd", "msgrcv", "msgctl", "semtimedop", "mq_open", "mq_unlink",
                  "mq_timedsend", "mq_timedreceive", "mq_notify", "mq_getsetattr", "add_key",
                  "request_key", "keyctl", "sendmsg", "sendmmsg", "landlock_create_ruleset",
                  "landlock_add_rule", "landlock_restrict_self")
# Allowed only when argument 0 (a pid) is 0 (the caller) or the worker's pid.
_SELF_OR_ZERO_ARG0 = ("prlimit64", "sched_setparam", "sched_setscheduler", "sched_setaffinity",
                      "sched_setattr")
_PRIO_PROCESS, _IOPRIO_WHO_PROCESS = 0, 1
_AF_UNIX, _AF_INET, _AF_INET6 = 1, 2, 10
_SOCK_STREAM, _SOCK_TYPE_MASK, _IPPROTO_TCP = 1, 0xF, 6
_CLONE_THREAD = 0x00010000
# CLONE_NEWNS | NEWCGROUP | NEWUTS | NEWIPC | NEWUSER | NEWPID | NEWNET. (CLONE_NEWTIME,
# 0x80, exists only for unshare/clone3, both denied; in clone() 0x80 is part of CSIGNAL.)
_CLONE_NEW_MASK = 0x7E020000
_F_SETOWN, _F_SETSIG, _F_SETOWN_EX = 8, 10, 15
_FIOSETOWN, _SIOCSPGRP, _TIOCSPGRP = 0x8901, 0x8902, 0x5410
_EACCES, _ENOSYS, _EOPNOTSUPP = 13, 38, 95
_RET_ALLOW, _RET_ERRNO = 0x7FFF0000, 0x00050000
_LD_W_ABS, _JEQ, _JGE, _JSET, _AND, _RET = 0x20, 0x15, 0x35, 0x45, 0x54, 0x06
_PR_GET_SECCOMP, _SYS_SECCOMP, _SECCOMP_SET_MODE_FILTER, _SECCOMP_FILTER_FLAG_TSYNC = 21, 317, 1, 1
# struct seccomp_data: int nr; __u32 arch; __u64 ip; __u64 args[6]. Each
# argument's low 32 bits come first (little-endian x86_64). Every argument
# checked here is an int or unsigned int in the kernel (pid, tgid, fcntl and
# ioctl command), which the kernel truncates to its low 32 bits, so the low
# word is exactly the value the kernel acts on.
_OFF_NR, _OFF_ARCH = 0, 4
_OFF_ARG = (16, 24, 32, 40, 48, 56)


def seccomp_supported() -> bool:
    """True where the filter below is defined and the kernel offers seccomp.

    Only x86_64 is supported: the filter uses x86_64 system call numbers and
    is tested only there. Elsewhere no filter is installed, which is a
    `sandbox` failure in required mode."""
    if not _x86_64_linux():
        return False
    return _libc().prctl(_PR_GET_SECCOMP, 0, 0, 0, 0) >= 0


def _seccomp_program(allow_tcp: bool, self_pid: int) -> List[Tuple[int, int, int, int]]:
    """Assemble the BPF filter. Jumps name labels, resolved at the end.

    Denied (EACCES) unless stated:
      * any non-x86_64 ABI (i386 `int 0x80`) and x32 system calls;
      * sockets: `socket` except TCP with the network capability;
        `socketpair` except AF_UNIX stream; `listen`, `accept`, `accept4`
        (a kernel-chosen port would bypass Landlock's bind rule); io_uring;
      * processes and namespaces: `fork`, `vfork`, `clone` without
        CLONE_THREAD or with any CLONE_NEW* flag, `unshare`, `setns`;
        `clone3` returns ENOSYS so libc falls back to the inspectable `clone`;
      * signals to anything but this process: `kill`, `tgkill`,
        `rt_sigqueueinfo` and `rt_tgsigqueueinfo` unless the target pid/tgid
        is `self_pid` (so pid 0, -1 and process groups are denied); `tkill`
        and the pidfd calls always; SIGIO/SIGURG ownership (`fcntl`
        F_SETOWN, F_SETOWN_EX, F_SETSIG; `ioctl` FIOSETOWN, SIOCSPGRP,
        TIOCSPGRP);
      * changing another process: `prlimit64` and the `sched_set*` calls
        unless the pid is 0 or `self_pid` (a lowered RLIMIT_CPU makes the
        kernel kill the target); `setpriority` and `ioprio_set` unless they
        name one process (PRIO_PROCESS, IOPRIO_WHO_PROCESS) that is 0 or
        `self_pid`; `ptrace`, `process_vm_*`, `kcmp`, `migrate_pages`,
        `move_pages`, `perf_event_open`, `process_madvise` and
        `process_mrelease` always;
      * objects shared with other processes and not mediated by Landlock:
        System V IPC, POSIX message queues and the keyring calls;
      * hidden storage (F5 remediation): `sendmsg` and `sendmmsg` (no
        descriptor passing), the three Landlock calls (no new rulesets
        after the sandbox's own), and `fallocate` with any mode but 0
        (EOPNOTSUPP: KEEP_SIZE and the range modes bypass RLIMIT_FSIZE).
    A thread id other than `self_pid` counts as another process: the
    worker's extra threads can change their own settings only with pid 0.
    Everything else is allowed; Landlock and the capability drop still apply.
    """
    if not 0 < self_pid < 2 ** 31:
        raise SandboxError(f"invalid pid {self_pid} for the seccomp signal rule")
    deny, enosys, allow = "deny", "enosys", "allow"
    n = _NR
    prog: List[tuple] = [
        (_LD_W_ABS, 0, 0, _OFF_ARCH),
        (_JEQ, 0, deny, _AUDIT_ARCH_X86_64),       # i386 (int 0x80) and any other ABI
        (_LD_W_ABS, 0, 0, _OFF_NR),
        (_JGE, deny, 0, _X32_SYSCALL_BIT),         # x32 ABI
        (_JEQ, "socket" if allow_tcp else deny, 0, n["socket"]),
        (_JEQ, "socketpair", 0, n["socketpair"]),
    ]
    for name in _ALWAYS_DENIED:
        prog.append((_JEQ, deny, 0, n[name]))
    for name in _SELF_OR_ZERO_ARG0:
        prog.append((_JEQ, "self_or_zero_arg0", 0, n[name]))
    prog += [
        (_JEQ, "setpriority", 0, n["setpriority"]),
        (_JEQ, "ioprio_set", 0, n["ioprio_set"]),
    ]
    prog += [
        (_JEQ, enosys, 0, n["clone3"]),            # flags are in memory; glibc falls back to clone
        (_JEQ, "clone", 0, n["clone"]),
        (_JEQ, "own_arg0", 0, n["kill"]),
        (_JEQ, "own_arg0", 0, n["tgkill"]),
        (_JEQ, "own_arg0", 0, n["rt_sigqueueinfo"]),
        (_JEQ, "own_arg0", 0, n["rt_tgsigqueueinfo"]),
        (_JEQ, "fcntl", 0, n["fcntl"]),
        (_JEQ, "ioctl", 0, n["ioctl"]),
        (_JEQ, "fallocate", 0, n["fallocate"]),
        (_RET, 0, 0, _RET_ALLOW),
        ("fallocate",),
        (_LD_W_ABS, 0, 0, _OFF_ARG[1]),            # mode: only plain allocation (0)
        (_JEQ, allow, "eopnotsupp", 0),
        ("clone",),
        (_LD_W_ABS, 0, 0, _OFF_ARG[0]),
        (_JSET, deny, 0, _CLONE_NEW_MASK),         # no namespaces, even for threads
        (_JSET, allow, deny, _CLONE_THREAD),       # threads only
        ("own_arg0",),
        (_LD_W_ABS, 0, 0, _OFF_ARG[0]),
        (_JEQ, allow, deny, self_pid),
        ("setpriority",),
        (_LD_W_ABS, 0, 0, _OFF_ARG[0]),
        (_JEQ, "self_or_zero_arg1", deny, _PRIO_PROCESS),
        ("ioprio_set",),
        (_LD_W_ABS, 0, 0, _OFF_ARG[0]),
        (_JEQ, "self_or_zero_arg1", deny, _IOPRIO_WHO_PROCESS),
        ("self_or_zero_arg1",),
        (_LD_W_ABS, 0, 0, _OFF_ARG[1]),
        (_JEQ, allow, 0, 0),
        (_JEQ, allow, deny, self_pid),
        ("self_or_zero_arg0",),
        (_LD_W_ABS, 0, 0, _OFF_ARG[0]),
        (_JEQ, allow, 0, 0),
        (_JEQ, allow, deny, self_pid),
        ("fcntl",),
        (_LD_W_ABS, 0, 0, _OFF_ARG[1]),
        (_JEQ, deny, 0, _F_SETOWN),
        (_JEQ, deny, 0, _F_SETOWN_EX),
        (_JEQ, deny, allow, _F_SETSIG),
        ("ioctl",),
        (_LD_W_ABS, 0, 0, _OFF_ARG[1]),
        (_JEQ, deny, 0, _FIOSETOWN),
        (_JEQ, deny, 0, _SIOCSPGRP),
        (_JEQ, deny, allow, _TIOCSPGRP),
    ]
    if allow_tcp:
        prog += [
            ("socket",),
            (_LD_W_ABS, 0, 0, _OFF_ARG[0]),
            (_JEQ, "stype", 0, _AF_INET),
            (_JEQ, "stype", deny, _AF_INET6),
            ("stype",),
            (_LD_W_ABS, 0, 0, _OFF_ARG[1]),
            (_AND, 0, 0, _SOCK_TYPE_MASK),
            (_JEQ, "sproto", deny, _SOCK_STREAM),
            ("sproto",),
            (_LD_W_ABS, 0, 0, _OFF_ARG[2]),
            (_JEQ, allow, 0, 0),
            (_JEQ, allow, deny, _IPPROTO_TCP),
        ]
    prog += [
        ("socketpair",),
        (_LD_W_ABS, 0, 0, _OFF_ARG[0]),
        (_JEQ, "ptype", deny, _AF_UNIX),
        ("ptype",),
        (_LD_W_ABS, 0, 0, _OFF_ARG[1]),
        (_AND, 0, 0, _SOCK_TYPE_MASK),
        (_JEQ, allow, deny, _SOCK_STREAM),
        ("allow",), (_RET, 0, 0, _RET_ALLOW),
        ("deny",), (_RET, 0, 0, _RET_ERRNO | _EACCES),
        ("enosys",), (_RET, 0, 0, _RET_ERRNO | _ENOSYS),
        ("eopnotsupp",), (_RET, 0, 0, _RET_ERRNO | _EOPNOTSUPP),
    ]
    labels: Dict[str, int] = {}
    code: List[tuple] = []
    for ins in prog:
        if len(ins) == 1:
            labels[ins[0]] = len(code)
        else:
            code.append(ins)
    out = []
    for i, (op, jt, jf, k) in enumerate(code):
        def rel(target: Any) -> int:
            if not isinstance(target, str):
                return target
            off = labels[target] - (i + 1)
            if not 0 <= off <= 255:
                raise SandboxError("seccomp program jump out of range")
            return off
        out.append((op, rel(jt), rel(jf), k))
    return out


class _SockFilter(ctypes.Structure):
    _fields_ = [("code", ctypes.c_uint16), ("jt", ctypes.c_uint8), ("jf", ctypes.c_uint8),
                ("k", ctypes.c_uint32)]


class _SockFprog(ctypes.Structure):
    _fields_ = [("len", ctypes.c_ushort), ("filter", ctypes.POINTER(_SockFilter))]


def apply_seccomp(allow_tcp: bool) -> Dict[str, Any]:
    """Install the transport, process, namespace and signal filter (see _seccomp_program).

    Needs no-new-privileges (set before). Returns {"seccomp": False} where
    unsupported; raises SandboxError if supported but installation fails."""
    if not seccomp_supported():
        return {"seccomp": False}
    program = _seccomp_program(allow_tcp, os.getpid())
    filters = (_SockFilter * len(program))(*[_SockFilter(*ins) for ins in program])
    fprog = _SockFprog(len(program), filters)
    if _libc().syscall(_SYS_SECCOMP, ctypes.c_uint(_SECCOMP_SET_MODE_FILTER),
                       ctypes.c_uint(_SECCOMP_FILTER_FLAG_TSYNC), ctypes.byref(fprog)) != 0:
        raise _err("seccomp(SET_MODE_FILTER)")
    return {"seccomp": True, "seccomp_tcp": allow_tcp, "signals_self_only": True,
            "other_processes_unchangeable": True, "shared_ipc_denied": True,
            "namespaces_denied": True, "listen_denied": True, "fd_passing_denied": True,
            "landlock_calls_denied": True, "fallocate_mode0_only": True}
