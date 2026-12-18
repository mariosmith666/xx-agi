"""Analyst: deterministic summary statistics over text input."""
from __future__ import annotations

import re
import statistics
from collections import Counter

from ..agent import Agent, AgentError, Context, Result, register

NUM_RE = re.compile(r"(?<![\w.])-?\d+(?:\.\d+)?(?![\w.])")
WORD_RE = re.compile(r"[A-Za-z][A-Za-z'-]{2,}")
STOP = frozenset(
    "the and for are but not you all any can had her was one our out has have "
    "this that with from they will what when your which their there been were".split()
)


@register
class Analyst(Agent):
    name = "analyst"
    description = "Summarize text: line/word counts, top terms, numeric stats."

    def run(self, task: str, ctx: Context) -> Result:
        if not task.strip():
            raise AgentError("analyst needs input text (argument, stdin, or upstream agent)")
        top_n = int(ctx.options.get("top", 10))

        lines = task.splitlines()
        words = WORD_RE.findall(task.lower())
        top = Counter(w for w in words if w not in STOP).most_common(top_n)
        nums = [float(n) for n in NUM_RE.findall(task)]

        data: dict = {
            "lines": len(lines),
            "words": len(task.split()),
            "unique_terms": len(set(words)),
            "top_terms": top,
        }
        if nums:
            data["numbers"] = {
                "count": len(nums),
                "min": min(nums),
                "max": max(nums),
                "mean": statistics.fmean(nums),
                "median": statistics.median(nums),
                "stdev": statistics.stdev(nums) if len(nums) > 1 else 0.0,
            }

        out = [f"lines={data['lines']} words={data['words']} terms={data['unique_terms']}"]
        if top:
            out.append("top: " + ", ".join(f"{w}({c})" for w, c in top))
        if nums:
            n = data["numbers"]
            out.append(
                "numbers: n={count} min={min:g} max={max:g} mean={mean:.4g} "
                "median={median:g} stdev={stdev:.4g}".format(**n)
            )
        return Result(output="\n".join(out), data=data)
