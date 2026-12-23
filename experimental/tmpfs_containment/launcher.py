"""EXPERIMENTAL tmpfs containment launcher. Not used by production code.

    python3 -I -S -B launcher.py MOUNTPOINT SIZE_BYTES INODES -- ARGV...

Creates a user and mount namespace, mounts a size-limited tmpfs on
MOUNTPOINT, sets no-new-privileges and executes ARGV in it. The process
is never UID 0 inside the namespace, so execve clears every capability it
had there. Any failure exits 70 with one line on stderr, and nothing is
executed. See docs/EXPERIMENT_TMPFS_CONTAINMENT_DESIGN.md.
"""
import ctypes
import os
import stat
import sys

FAIL = 70
MIN_SIZE, MAX_SIZE = 1 << 20, 4 << 30
MIN_INODES, MAX_INODES = 16, 1_000_000
CLONE_NEWNS, CLONE_NEWUSER = 0x00020000, 0x10000000
MS_NOSUID, MS_NODEV, MS_NOEXEC, MS_REC, MS_PRIVATE = 0x2, 0x4, 0x8, 0x4000, 0x40000
PR_SET_NO_NEW_PRIVS = 38


def fail(msg):
    sys.stderr.write(f"tmpfs-launcher: {msg}\n")
    sys.stderr.flush()
    os._exit(FAIL)


def parse(argv):
    if "--" not in argv:
        fail("usage: MOUNTPOINT SIZE INODES -- ARGV...")
    i = argv.index("--")
    head, cmd = argv[:i], argv[i + 1:]
    if len(head) != 3 or not cmd:
        fail("usage: MOUNTPOINT SIZE INODES -- ARGV...")
    mp = head[0]
    try:
        size, inodes = int(head[1]), int(head[2])
    except ValueError:
        fail("size and inodes must be integers")
    if not MIN_SIZE <= size <= MAX_SIZE:
        fail(f"size must be {MIN_SIZE}..{MAX_SIZE} bytes")
    if not MIN_INODES <= inodes <= MAX_INODES:
        fail(f"inodes must be {MIN_INODES}..{MAX_INODES}")
    if not os.path.isabs(mp) or os.path.realpath(mp) != os.path.normpath(mp):
        fail("mountpoint must be an absolute path without symlinks")
    try:
        st = os.lstat(mp)
        empty = not os.listdir(mp)
    except OSError as exc:
        fail(f"mountpoint: {exc.strerror}")
    if not stat.S_ISDIR(st.st_mode):
        fail("mountpoint is not a directory")
    if st.st_uid != os.getuid():
        fail("mountpoint is not owned by the caller")
    if not empty:
        fail("mountpoint is not empty")
    if not os.path.isabs(cmd[0]):
        fail("program path must be absolute")
    return mp, size, inodes, cmd


def main():
    mp, size, inodes, cmd = parse(sys.argv[1:])
    libc = ctypes.CDLL(None, use_errno=True)

    def check(rc, what):
        if rc != 0:
            fail(f"{what}: {os.strerror(ctypes.get_errno())}")

    uid, gid = os.getuid(), os.getgid()
    inside_uid = uid if uid != 0 else 1000   # never root inside: execve drops all capabilities
    inside_gid = gid if gid != 0 else 1000
    check(libc.unshare(CLONE_NEWUSER | CLONE_NEWNS), "unshare")
    try:
        for name, text in (("setgroups", "deny"), ("uid_map", f"{inside_uid} {uid} 1"),
                           ("gid_map", f"{inside_gid} {gid} 1")):
            with open(f"/proc/self/{name}", "w") as fh:
                fh.write(text)
    except OSError as exc:
        fail(f"id maps: {exc.strerror}")
    check(libc.mount(None, b"/", None, MS_REC | MS_PRIVATE, None), "make / private")
    opts = f"size={size},nr_inodes={inodes},mode=0700,uid={inside_uid},gid={inside_gid}"
    check(libc.mount(b"xxagi-tmpfs", mp.encode(), b"tmpfs", MS_NOSUID | MS_NODEV | MS_NOEXEC,
                     opts.encode()), "mount tmpfs")
    check(libc.prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0), "no_new_privs")
    try:
        os.execv(cmd[0], cmd)
    except OSError as exc:
        fail(f"execv: {exc.strerror}")


if __name__ == "__main__":
    main()
