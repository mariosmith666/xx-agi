"""Capabilities a third-party plugin can request and the user can grant.

A plugin *declares* the capabilities it needs in its manifest (see
`integrity.py`). The user *grants* them in the trust file (see
`plugin_config.py`). A plugin runs only if the two sets are identical: an
undeclared grant is a configuration error, and an ungranted declaration
blocks the plugin. Nothing is granted implicitly.

Enforcement happens in the worker process (`sandbox.py`). Where the kernel
offers Landlock (ABI >= 4) and the seccomp filter is available (Linux
x86_64), the rules below are enforced by the kernel. Otherwise they are not
fully enforced, and a plugin runs only if its trust record opts into
`"enforcement": "best_effort"`.
"""
from __future__ import annotations

from typing import Dict

READ_ROOT = "read_root"
TEMP_STORAGE = "temp_storage"
WRITE_OUTPUT = "write_output"
NETWORK = "network"

CAPABILITIES: Dict[str, str] = {
    READ_ROOT: "read files and directories under --root (passed as ctx.root)",
    TEMP_STORAGE: "a private, initially empty, writable directory (ctx.temp_dir), "
                  "deleted when the worker ends",
    WRITE_OUTPUT: "create and modify files under the output directory recorded in "
                  "the trust record (ctx.output_dir)",
    NETWORK: "outgoing TCP connections to the ports recorded in the trust record",
}

# How each capability is (or is not) enforced. Shown by `xx plugins inspect`
# and documented in docs/SECURITY_MODEL.md.
ENFORCEMENT: Dict[str, str] = {
    READ_ROOT: "Landlock read rule on the resolved root (kernel-enforced)",
    TEMP_STORAGE: "Landlock read/write rule on the worker's private directory (kernel-enforced)",
    WRITE_OUTPUT: "Landlock read/write rule on the approved directory (kernel-enforced)",
    NETWORK: "Landlock TCP connect rule per approved port (Landlock ABI >= 4) and a seccomp "
             "filter allowing only TCP sockets; UDP, UNIX, raw and other sockets stay denied",
}
