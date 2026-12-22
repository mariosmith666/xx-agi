"""Researcher: offline keyword search over a local file tree."""
from __future__ import annotations

import io
from typing import Dict, List

from .. import fs, strictjson
from ..agent import Agent, AgentError, Context, Result, register
from ..options import ChoiceOption, IntOption
from ..sanitize import safe_text

MAX_TERMS = 32
MAX_LINE_CHARS = 300
LIMIT_MAX = 10_000
HIT_OVERHEAD_BYTES = 48  # JSON keys, quotes and line number of one hit


def data_budget() -> int:
    """Bytes of hit data (path + text) collected before stopping.

    Three quarters of the strict JSON limit, so `Result.data` always passes
    validation, even with very long paths or 4-byte characters.
    """
    return strictjson.MAX_JSON_BYTES * 3 // 4


@register
class Researcher(Agent):
    name = "researcher"
    description = "Find lines in local text files that contain every query term."
    role = "researcher"   # local retrieval only: no internet search
    permissions = ("read_root",)
    output_keys = ("hits", "files_scanned", "truncated", "size_capped", "limit", "skipped",
                   "errors", "errors_total")
    options = {
        "limit": IntOption(50, 1, LIMIT_MAX, "maximum number of matching lines to return"),
        "symlinks": ChoiceOption("skip", ("skip", "inside"),
                                 "skip: never follow symlinks; inside: follow links that stay inside --root"),
    }

    def run(self, task: str, ctx: Context) -> Result:
        terms = [t.casefold() for t in task.split()]
        if not terms:
            raise AgentError("researcher needs at least one search term")
        if len(terms) > MAX_TERMS:
            raise AgentError(f"researcher accepts at most {MAX_TERMS} search terms, got {len(terms)}")
        try:
            root = fs.resolve_root(ctx.root)
        except OSError:
            raise AgentError(f"not a directory: {safe_text(ctx.root)}") from None
        limit = self.option(ctx, "limit")
        policy = self.option(ctx, "symlinks")

        report = fs.ScanReport()
        hits: List[Dict] = []
        truncated = False
        size_capped = False
        budget, used = data_budget(), 0
        for rel, path in fs.iter_files(root, report, policy):
            try:
                text = fs.read_text(path, root_real=root)
            except fs.SkipFile as skip:
                report.skip(skip.reason)
                continue
            except fs.OutsideRoot as exc:
                report.error(safe_text(rel, allow_tab=False), exc)
                report.escapes.append(rel)
                continue
            except OSError as exc:
                report.error(safe_text(rel, allow_tab=False), exc)
                continue
            report.files_scanned += 1
            for lineno, line in enumerate(io.StringIO(text, newline=None), 1):
                if all(t in line.casefold() for t in terms):
                    hit = {
                        "path": safe_text(rel, allow_tab=False),
                        "line": lineno,
                        "text": safe_text(line.rstrip("\n")[:MAX_LINE_CHARS]),
                    }
                    used += (len(hit["path"].encode("utf-8")) + len(hit["text"].encode("utf-8"))
                             + HIT_OVERHEAD_BYTES)
                    if used > budget:
                        truncated = size_capped = True
                        break
                    hits.append(hit)
                    if len(hits) >= limit:
                        truncated = True
                        break
            if truncated:
                break

        warnings = []
        if size_capped:
            warnings.append(f"stopped after {len(hits)} hit(s): result data reached the "
                            f"{budget}-byte size budget")
        if report.errors_total:
            warnings.append(f"{report.errors_total} path(s) could not be read "
                            f"(permission denied, vanished, or symlink race); see data.errors")
        if report.escapes:
            shown = ", ".join(safe_text(p, allow_tab=False) for p in report.escapes[:5])
            warnings.append(f"refused {len(report.escapes)} symlink(s) resolving outside the root: {shown}")
        if report.skipped.get("symlink"):
            warnings.append(f"{report.skipped['symlink']} symlink(s) not followed "
                            f"(use -o symlinks=inside to follow links that stay inside the root)")

        return Result(
            output="\n".join(f"{h['path']}:{h['line']}: {h['text']}" for h in hits),
            data={
                "hits": hits,
                "files_scanned": report.files_scanned,
                "truncated": truncated,
                "size_capped": size_capped,
                "limit": limit,
                "skipped": dict(sorted(report.skipped.items())),
                "errors": report.errors,
                "errors_total": report.errors_total,
            },
            ok=bool(hits),
            warnings=warnings,
        )
