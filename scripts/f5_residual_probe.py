"""F5 residual measurement (evidence for docs/STAGE_0_3_2_F5_ASSESSMENT.md).

Measurement only: it changes nothing. It starts a real sandboxed plugin
worker through the test harness of tests/test_sandbox_closure.py.

Variant R: write N files of M MiB with write(2) (data outside any mapping),
map only the first 4 KiB MAP_SHARED, close the fd, unlink, hold. A non-root
meter counts the 4 KiB mapping, not the allocated blocks.
Variant D (control): the 0.3.2 closure vector (map whole file, write through it).
Variant P: as R, but the 4 KiB mapping is MAP_PRIVATE.
Usage (from the repository root):
    python3 scripts/f5_residual_probe.py COUNT MIB HOLD [residual|private|control]
Run it as root and as an unprivileged user; see the assessment for results.
Writes COUNT x MIB MiB to a private temporary directory; all of it is freed
when the worker exits.
"""
import json, os, sys, time, unittest
sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "tests"))
sys.argv, ARGS = sys.argv[:1], sys.argv[1:]
import test_sandbox_closure as T

EXTRA = r'''
        if cmd == "residual":
            count, mib, hold = int(args[0]), int(args[1]), float(args[2])
            mflags = 2 if len(args) > 3 and args[3] == "private" else 1
            libc = ctypes.CDLL(None, use_errno=True)
            libc.mmap.restype = ctypes.c_void_p
            libc.mmap.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int, ctypes.c_int,
                                  ctypes.c_int, ctypes.c_long]
            allocated = 0
            t0 = time.monotonic()
            for i in range(count):
                path = os.path.join(base, "r%05d" % i)
                fd = os.open(path, os.O_CREAT | os.O_RDWR, 0o600)
                for _ in range(mib):
                    os.write(fd, chunk)
                addr = libc.mmap(None, 4096, 1, mflags, fd, 0)
                if addr in (None, ctypes.c_void_p(-1).value):
                    raise OSError(ctypes.get_errno(), "mmap")
                allocated += os.fstat(fd).st_blocks * 512
                os.close(fd)
                os.unlink(path)
            st = os.statvfs(base)
            free = st.f_bavail * st.f_frsize
            write_s = time.monotonic() - t0
            time.sleep(hold)
            return Result(json.dumps({"files": count, "allocated_MiB": allocated >> 20,
                                      "fs_free_MiB_while_held": free >> 20,
                                      "write_seconds": round(write_s, 2)}))
'''
marker = '        if cmd == "mmapdel":'
PROBE = T.CLOSURE_PROBE.replace(marker, EXTRA.lstrip("\n").rstrip() + "\n" + marker, 1)

class Run(T.ClosureWorkerTest):
    def runTest(self):
        count, mib, hold = ARGS[0], ARGS[1], ARGS[2]
        variant = ARGS[3] if len(ARGS) > 3 else "residual"
        T.CLOSURE_PROBE = PROBE
        st0 = os.statvfs("/tmp"); free0 = (st0.f_bavail * st0.f_frsize) >> 20
        cmd = "mmapdel" if variant == "control" else "residual"
        extra = " private" if variant == "private" else ""
        code, out, err, elapsed = self.run_disk(f"{cmd} temp {count} {mib} {hold}{extra}")
        tail = err.strip().splitlines()[-1] if err.strip() else ""
        print(json.dumps({"variant": variant, "euid": os.geteuid(), "count": int(count), "mib": int(mib),
                          "exit": code, "elapsed_s": round(elapsed, 2), "fs_free_MiB_before": free0,
                          "plugin_output": out.strip()[:300], "cli_error": tail[:300]}))

r = unittest.TextTestRunner(verbosity=0).run(Run())
sys.exit(0 if r.wasSuccessful() else 1)
