"""Critic: advisory, deterministic review of a finished run (Stage 0.4).

The findings are structured observations about the run record. They have
no enforcement authority: they don't change any task's state. They are
produced by the same system that ran the tasks, so they are not
independent verification, and a run with no findings is not thereby
correct.
"""
from __future__ import annotations

from typing import Any, Dict, List

from . import states as S


def _finding(code: str, severity: str, task: Any, message: str, evidence: str = "") -> Dict[str, Any]:
    return {"code": code, "severity": severity, "task": task, "message": message,
            "evidence": evidence}


def review(run: Any) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    for tid in run.plan.order:
        t = run.tasks[tid]
        spec = run.plan.task(tid)
        if t.state == S.FAILED and t.error:
            out.append(_finding("task_failed", "error", tid,
                                f"{t.agent} failed ({t.error['category']})", t.error["message"]))
        elif t.state == S.CANCELLED:
            out.append(_finding("task_cancelled", "warning", tid, "task was cancelled"))
        if t.state == S.COMPLETED and not spec.accept:
            out.append(_finding("unverified", "warning", tid,
                                "completed without acceptance criteria; nothing about the "
                                "result was checked beyond the result contract"))
        if t.result is not None and t.result.warnings:
            out.append(_finding("agent_warnings", "info", tid,
                                f"{len(t.result.warnings)} warning(s) from the agent",
                                t.result.warnings[0]))
        if len(t.attempts) > 1:
            out.append(_finding("retried", "info", tid, f"{len(t.attempts)} attempts",
                                ", ".join(a.outcome for a in t.attempts)))
        if any(a.outcome == S.TIMEOUT for a in t.attempts):
            out.append(_finding("abandoned_attempt", "warning", tid,
                                "a timed-out attempt of an in-process agent may still be "
                                "running in the background; its result was discarded"))
    final = run.final
    if final is not None and final.state == S.COMPLETED and final.result is not None \
            and not final.result.output.strip():
        out.append(_finding("empty_final_output", "warning", final.id,
                            "the final task completed with empty output"))
    return out
