"""EXPERIMENTAL parent side of tmpfs containment. Not used by production code."""
from __future__ import annotations

import os
import subprocess
import sys
import tempfile
from typing import Dict, List, Tuple

LAUNCHER = os.path.join(os.path.dirname(os.path.abspath(__file__)), "launcher.py")
FAIL = 70


def wrap(argv: List[str], mountpoint: str, size: int, inodes: int) -> List[str]:
    """The command line that runs `argv` on a private tmpfs at `mountpoint`."""
    return [sys.executable, "-I", "-S", "-B", LAUNCHER, mountpoint, str(size), str(inodes),
            "--", *argv]


def probe() -> Tuple[bool, str]:
    """Whether containment works here: actually runs the launcher once."""
    mp = tempfile.mkdtemp(prefix="xxagi-tmpfs-probe-")
    try:
        p = subprocess.run(wrap(["/bin/true"], mp, 1 << 20, 16), capture_output=True, text=True,
                           timeout=30)
        if p.returncode == 0:
            return True, "user and mount namespaces with tmpfs available"
        return False, (p.stderr.strip() or f"launcher exit {p.returncode}")
    finally:
        os.rmdir(mp)


def usage(pid: int, mountpoint: str) -> Dict[str, int]:
    """Bytes and inodes in use on the worker's tmpfs, seen through its own
    mount namespace (/proc/<pid>/root). Includes deleted files still held."""
    st = os.statvfs(f"/proc/{pid}/root{mountpoint}")
    return {"used_bytes": (st.f_blocks - st.f_bfree) * st.f_frsize,
            "used_inodes": st.f_files - st.f_ffree,
            "size_bytes": st.f_blocks * st.f_frsize}
