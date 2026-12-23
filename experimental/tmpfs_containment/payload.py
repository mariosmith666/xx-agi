"""EXPERIMENTAL test payload, run inside the containment. Prints one JSON line."""
import ctypes, json, mmap, os, socket, struct, sys, time

mp, mode = sys.argv[1], sys.argv[2]
libc = ctypes.CDLL(None, use_errno=True)
libc.syscall.restype = ctypes.c_long
out = {"mode": mode, "uid": os.getuid()}
for line in open("/proc/self/status"):
    if line.startswith("CapEff"):
        out["CapEff"] = line.split()[1]


def fill(path, mib):
    fd = os.open(path, os.O_CREAT | os.O_RDWR, 0o600)
    n = 0
    try:
        for _ in range(mib):
            os.write(fd, b"x" * (1 << 20))
            n += 1
    except OSError as exc:
        out.setdefault("errors", []).append(exc.strerror)
    return fd, n


def err():
    return os.strerror(ctypes.get_errno())


if mode == "write":
    _, out["written_mib"] = fill(mp + "/a", int(sys.argv[3]))
elif mode == "inodes":
    n = 0
    try:
        while True:
            open(f"{mp}/f{n}", "w").close()
            n += 1
    except OSError as exc:
        out["files"], out["error"] = n, exc.strerror
elif mode == "holders":
    keep, retained = [], 0
    for i, how in enumerate(("fd", "private", "shared", "scm", "landlock")):
        path = f"{mp}/h{i}"
        fd, n = fill(path, 50)
        if how == "fd":
            keep.append(fd)
        elif how in ("private", "shared"):
            flag = mmap.MAP_PRIVATE if how == "private" else mmap.MAP_SHARED
            keep.append(mmap.mmap(fd, 4096, flag, mmap.PROT_READ))
            os.close(fd)
        elif how == "scm":
            a, b = socket.socketpair()
            keep += [a, b]
            a.sendmsg([b"x"], [(socket.SOL_SOCKET, socket.SCM_RIGHTS, struct.pack("i", fd))])
            os.close(fd)
        else:   # Landlock domain; the launcher set no_new_privs
            rs = libc.syscall(444, ctypes.c_char_p(struct.pack("QQQ", 1, 0, 0)), ctypes.c_size_t(8), 0)
            ok = rs >= 0 and libc.syscall(445, rs, 1, ctypes.c_char_p(struct.pack("=Qi", 1, fd)), 0) == 0 \
                and libc.syscall(446, rs, 0) == 0
            out["landlock_domain_holds"] = bool(ok)
            os.close(fd)
        os.unlink(path)
        retained += n
    st = os.statvfs(mp)
    out["retained_mib"] = retained
    out["used_mib"] = ((st.f_blocks - st.f_bfree) * st.f_frsize) >> 20
    _, out["more_written_mib"] = fill(mp + "/more", 100)
elif mode == "fallocate":
    fd = os.open(mp + "/fa", os.O_CREAT | os.O_RDWR, 0o600)
    rc = libc.fallocate(fd, 1, ctypes.c_long(0), ctypes.c_long(1 << 30))
    out["fallocate"] = "ok" if rc == 0 else err()
elif mode == "memfd":
    if hasattr(os, "memfd_create"):
        fd = os.memfd_create("x")
    else:   # some builds lack it: memfd_create(2) is system call 319 on x86_64
        fd = libc.syscall(319, b"x", 0)
        if fd < 0:
            raise OSError(ctypes.get_errno(), "memfd_create")
    for _ in range(int(sys.argv[3])):
        os.write(fd, b"x" * (1 << 20))
    out["memfd_mib"] = int(sys.argv[3])
elif mode == "escape":
    out["umount"] = "ok" if libc.umount2(mp.encode(), 2) == 0 else err()
    out["remount"] = "ok" if libc.mount(None, mp.encode(), None, 0x20, b"size=8g") == 0 else err()
    out["mount"] = "ok" if libc.mount(b"x", b"/tmp", b"tmpfs", 0, b"size=8g") == 0 else err()
elif mode == "nested":
    out["unshare"] = "ok" if libc.unshare(0x10000000 | 0x20000) == 0 else err()
    if out["unshare"] == "ok":
        out["mount_over"] = "ok" if libc.mount(b"x", mp.encode(), b"tmpfs", 0, b"size=1g") == 0 else err()
elif mode == "hold":
    _, out["held_mib"] = fill(mp + "/h", int(sys.argv[3]))
    print(json.dumps(out), flush=True)
    time.sleep(float(sys.argv[4]))
    sys.exit(0)
print(json.dumps(out))
