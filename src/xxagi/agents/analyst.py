"""Analyst: deterministic summary statistics over text input."""
from __future__ import annotations

import math
import re
import statistics
from collections import Counter
from typing import Any, Callable, Dict, List, Optional

from ..agent import Agent, AgentError, Context, Result, register
from ..options import IntOption

TOP_MAX = 1000
MAX_NUMBERS = 1_000_000

# ASCII digits only: a token like "٣" (Arabic-Indic three) is text, not a number.
NUM_RE = re.compile(r"(?<![\w.])-?[0-9]+(?:\.[0-9]+)?(?![\w.])")
# A term: starts with a letter (any script), then 2+ word chars, apostrophes or hyphens.
WORD_RE = re.compile(r"[^\W\d_][\w'\u2019-]{2,}")
STOP = frozenset(
    "the and for are but not you all any can had her was one our out has have "
    "this that with from they will what when your which their there been were".split()
)


def _stat(fn: Callable[[List[float]], float], values: List[float]) -> Optional[float]:
    """Run a statistic; None if it overflows or is not finite."""
    try:
        value = fn(values)
    except (OverflowError, ValueError, statistics.StatisticsError):
        return None
    return value if math.isfinite(value) else None


@register
class Analyst(Agent):
    name = "analyst"
    description = "Summarize text: line/word counts, top terms, numeric stats."
    role = "analyst"   # descriptive statistics, not proof of a conclusion
    permissions = ()
    output_keys = ("lines", "words", "unique_terms", "top_terms", "numbers")
    options = {
        "top": IntOption(10, 0, TOP_MAX, "number of most frequent terms to report (0 disables)"),
    }

    def run(self, task: str, ctx: Context) -> Result:
        if not task.strip():
            raise AgentError("analyst needs input text (argument, stdin, or upstream agent)")
        top_n = self.option(ctx, "top")

        words = WORD_RE.findall(task.casefold())
        top = Counter(w for w in words if w not in STOP).most_common(top_n) if top_n else []

        nums: List[float] = []
        non_finite = 0
        numbers_truncated = False
        for match in NUM_RE.finditer(task):
            if len(nums) >= MAX_NUMBERS:
                numbers_truncated = True
                break
            value = float(match.group())
            if math.isfinite(value):
                nums.append(value)
            else:  # e.g. a 400-digit literal overflows to inf
                non_finite += 1

        data: Dict[str, Any] = {
            "lines": len(task.splitlines()),
            "words": len(task.split()),
            "unique_terms": len(set(words)),
            "top_terms": top,
        }
        warnings: List[str] = []
        if nums:
            data["numbers"] = {
                "count": len(nums),
                "min": min(nums),
                "max": max(nums),
                "mean": _stat(statistics.fmean, nums),
                "median": _stat(statistics.median, nums),
                "stdev": _stat(statistics.stdev, nums) if len(nums) > 1 else 0.0,
            }
            if any(data["numbers"][k] is None for k in ("mean", "median", "stdev")):
                warnings.append("some statistics overflowed the float range and are reported as null")
        if non_finite:
            data["non_finite_skipped"] = non_finite
            warnings.append(f"skipped {non_finite} number(s) too large to represent as a float")
        if numbers_truncated:
            data["numbers_truncated"] = True
            warnings.append(f"numeric statistics use only the first {MAX_NUMBERS} numbers")

        out = [f"lines={data['lines']} words={data['words']} terms={data['unique_terms']}"]
        if top:
            out.append("top: " + ", ".join(f"{w}({c})" for w, c in top))
        if nums:
            n = data["numbers"]

            def fmt(v: Optional[float], spec: str) -> str:
                return "n/a" if v is None else format(v, spec)

            out.append(
                f"numbers: n={n['count']} min={n['min']:g} max={n['max']:g} "
                f"mean={fmt(n['mean'], '.4g')} median={fmt(n['median'], 'g')} "
                f"stdev={fmt(n['stdev'], '.4g')}")
        return Result(output="\n".join(out), data=data, warnings=warnings)
