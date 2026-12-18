"""Researcher: offline keyword search over a local file tree."""
from __future__ import annotations

import os

from ..agent import Agent, AgentError, Context, Result, register

SKIP_DIRS = {".git", ".hg", ".svn", "node_modules", "__pycache__", ".venv", "venv"}
MAX_FILE_BYTES = 2_000_000


@register
class Researcher(Agent):
    name = "researcher"
    description = "Find lines in local text files that contain every query term."

    def run(self, task: str, ctx: Context) -> Result:
        terms = [t.lower() for t in task.split()]
        if not terms:
            raise AgentError("researcher needs at least one search term")
        root = ctx.root
        if not os.path.isdir(root):
            raise AgentError(f"not a directory: {root}")
        limit = int(ctx.options.get("limit", 50))

        hits: list[dict] = []
        scanned = 0
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
            for fn in sorted(filenames):
                path = os.path.join(dirpath, fn)
                if _is_binary_or_large(path):
                    continue
                scanned += 1
                try:
                    with open(path, encoding="utf-8", errors="replace") as fh:
                        for lineno, line in enumerate(fh, 1):
                            low = line.lower()
                            if all(t in low for t in terms):
                                hits.append({
                                    "path": os.path.relpath(path, root),
                                    "line": lineno,
                                    "text": line.rstrip("\n")[:300],
                                })
                                if len(hits) >= limit:
                                    return _result(hits, scanned, truncated=True)
                except OSError:
                    continue
        return _result(hits, scanned, truncated=False)


def _is_binary_or_large(path: str) -> bool:
    try:
        if os.path.getsize(path) > MAX_FILE_BYTES:
            return True
        with open(path, "rb") as fh:
            return b"\0" in fh.read(4096)
    except OSError:
        return True


def _result(hits: list[dict], scanned: int, truncated: bool) -> Result:
    output = "\n".join(f"{h['path']}:{h['line']}: {h['text']}" for h in hits)
    return Result(
        output=output,
        data={"hits": hits, "files_scanned": scanned, "truncated": truncated},
        ok=bool(hits),
    )
