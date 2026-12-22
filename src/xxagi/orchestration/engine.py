"""Orchestration engine: run a validated plan through the registry (Stage 0.4).

What it does
* Validates the plan against the registry: every agent must exist (plugins
  are described in their isolated worker, exactly as `xx run` does) and
  every task's options must be declared by its agent.
* Runs tasks one at a time in a topological order. A task starts only when
  all its dependencies COMPLETED; if one failed or was cancelled, the task
  FAILS with `dependency_unavailable` without running.
* Each attempt runs the agent with the same contract checks as the CLI
  (`validate_result`), then the task's acceptance criteria.
* Bounded retries for retryable failures only (timeout, agent fault).
* Cancellation through a `CancelToken`, checked before each attempt.
* Every state change is an event with a monotonic timestamp; the run
  record (`Run.to_json`) is strict JSON.

What it does not do
* No parallel execution: tasks run sequentially, so agents never share
  the registry or a Context concurrently. Parallelism is a later stage.
* Timeouts of built-in agents can't preempt them: the attempt runs in a
  helper thread, and on timeout the engine stops waiting, marks the attempt
  timed out and moves on; the thread finishes in the background and its
  result is discarded. Plugins are additionally bounded (and killed) by
  their own worker timeout.
* Plugins keep every sandbox restriction: the engine calls them only
  through the registry, never directly.

Permissions and messages (Stage 0.4)
* Before a task runs, its agent's declared permissions are checked against
  its role's ceiling and the run's grants (see permissions.py); a task that
  needs more fails with permission_denied without running. A built-in
  without read_root gets no project root in its Context.
* Every hand-over is a Message whose sender, recipient, run and task ids
  are set by the engine. Text an agent produces is only ever a message
  body: it cannot change who sent it, which task it belongs to, or any
  permission, however it is formatted.
"""
from __future__ import annotations

import threading
import time
import uuid
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional

from .. import strictjson
from ..agent import AgentError, AgentFailure, Context, Result, validate_result
from ..options import resolve
from ..registry import Registry
from ..strictjson import describe_exception, type_name
from . import states as S
from .plan import Plan, PlanError
from . import permissions as P
from .verify import Check, check_result

MAX_RECORD_OUTPUT_CHARS = 100_000


class CancelToken:
    def __init__(self) -> None:
        self._event = threading.Event()
        self.reason = ""

    def cancel(self, reason: str = "cancelled") -> None:
        self.reason = reason
        self._event.set()

    @property
    def cancelled(self) -> bool:
        return self._event.is_set()


@dataclass
class Event:
    seq: int
    at: float          # seconds since the run started (monotonic)
    task: Optional[str]  # None for the run itself
    old: str
    new: str
    reason: str

    def to_json(self) -> Dict[str, Any]:
        return {"seq": self.seq, "at": round(self.at, 6), "task": self.task, "from": self.old,
                "to": self.new, "reason": self.reason}


@dataclass(frozen=True)
class Message:
    """A hand-over between components. Identity fields come from the engine only."""
    id: str
    run_id: str
    task_id: str
    sender: str        # "orchestrator" or "task:<id>/<agent>"
    recipient: str     # "task:<id>/<agent>" or "orchestrator"
    kind: str          # "task" | "result" | "failure"
    body: str

    def to_json(self) -> Dict[str, Any]:
        return {"id": self.id, "run_id": self.run_id, "task_id": self.task_id,
                "sender": self.sender, "recipient": self.recipient, "kind": self.kind,
                "body": strictjson.clip(self.body, 2000), "body_chars": len(self.body)}


@dataclass
class Attempt:
    number: int
    started: float
    duration: float
    outcome: str        # "ok" | category
    message: str = ""

    def to_json(self) -> Dict[str, Any]:
        return {"number": self.number, "started": round(self.started, 6),
                "duration": round(self.duration, 6), "outcome": self.outcome,
                "message": self.message}


@dataclass
class TaskRun:
    id: str
    agent: str
    state: str = S.CREATED
    attempts: List[Attempt] = field(default_factory=list)
    result: Optional[Result] = None
    checks: List[Check] = field(default_factory=list)
    error: Optional[Dict[str, str]] = None   # {"category", "kind", "message"}

    def to_json(self) -> Dict[str, Any]:
        r = self.result
        return {"id": self.id, "agent": self.agent, "state": self.state,
                "attempts": [a.to_json() for a in self.attempts],
                "result": None if r is None else {
                    "ok": r.ok, "output": strictjson.clip(r.output, MAX_RECORD_OUTPUT_CHARS),
                    "output_chars": len(r.output), "data": r.data, "warnings": r.warnings},
                "verification": [c.to_json() for c in self.checks],
                "verified": bool(self.checks) and all(c.passed for c in self.checks),
                "error": self.error}


@dataclass
class Run:
    id: str
    plan: Plan
    state: str = S.CREATED
    tasks: Dict[str, TaskRun] = field(default_factory=dict)
    events: List[Event] = field(default_factory=list)
    error: Optional[Dict[str, str]] = None
    started_wall: float = 0.0
    duration: float = 0.0
    findings: List[Dict[str, Any]] = field(default_factory=list)   # critic, advisory
    messages: List[Message] = field(default_factory=list)
    grants: List[str] = field(default_factory=list)

    @property
    def final(self) -> Optional[TaskRun]:
        """The last task in plan order that nothing depends on."""
        depended = {d for t in self.plan.tasks for d in t.depends_on}
        sinks = [i for i in self.plan.order if i not in depended]
        return self.tasks.get(sinks[-1]) if sinks else None

    def to_json(self) -> Dict[str, Any]:
        return {"run_id": self.id, "state": self.state, "error": self.error,
                "started_unix": round(self.started_wall, 3), "duration": round(self.duration, 6),
                "request": self.plan.request, "plan": self.plan.to_json(),
                "order": list(self.plan.order),
                "tasks": [self.tasks[i].to_json() for i in self.plan.order if i in self.tasks],
                "events": [e.to_json() for e in self.events],
                "grants": list(self.grants),
                "messages": [m.to_json() for m in self.messages],
                "critic": {"advisory": True,
                           "note": "deterministic checks by the same system; not independent "
                                   "verification and not proof of correctness",
                           "findings": self.findings}}


class Orchestrator:
    def __init__(self, registry: Registry, root: Optional[str] = ".",
                 on_event: Optional[Callable[[Event], None]] = None,
                 clock: Callable[[], float] = time.monotonic,
                 grants: Optional[frozenset] = None):
        self.registry = registry
        self.grants = P.DEFAULT_GRANTS if grants is None else frozenset(grants)
        self.root = root
        self.on_event = on_event
        self.clock = clock

    # ---------------------------------------------------------------- events
    def _move(self, run: Run, task: Optional[TaskRun], new: str, reason: str = "") -> None:
        holder = task if task is not None else run
        S.check_transition(holder.state, new)
        ev = Event(len(run.events) + 1, self.clock() - self._t0, task.id if task else None,
                   holder.state, new, strictjson.clip(reason, 500))
        holder.state = new
        run.events.append(ev)
        if self.on_event is not None:
            self.on_event(ev)

    def _fail(self, run: Run, task: TaskRun, category: str, kind: str, message: str) -> None:
        task.error = {"category": category, "kind": kind,
                      "message": strictjson.clip(message, 4 * strictjson.MAX_MESSAGE_CHARS)}
        self._move(run, task, S.FAILED, f"{category}: {message}")

    # ------------------------------------------------------------ validation
    def _validate(self, run: Run) -> Dict[str, Dict[str, Any]]:
        """Resolve every agent and its options. Returns parsed options per task."""
        parsed: Dict[str, Dict[str, Any]] = {}
        for spec in run.plan.tasks:
            try:
                self.registry.ensure(spec.agent)
            except AgentError as exc:
                raise PlanError(f"task {spec.id!r}: {exc}") from None
            cls = self.registry.agents[spec.agent]
            raw = {k: (str(v).lower() if type(v) is bool else str(v)) for k, v in spec.options.items()}
            try:
                parsed[spec.id] = resolve(raw, [(spec.agent, cls)])[spec.agent]
            except AgentError as exc:
                raise PlanError(f"task {spec.id!r}: {exc}") from None
        return parsed

    # ------------------------------------------------------------------- run
    def run(self, plan: Plan, cancel: Optional[CancelToken] = None) -> Run:
        cancel = cancel or CancelToken()
        self._t0 = self.clock()
        run = Run(uuid.uuid4().hex, plan, started_wall=time.time(), grants=sorted(self.grants))
        run.tasks = {t.id: TaskRun(t.id, t.agent) for t in plan.tasks}
        try:
            self._move(run, None, S.VALIDATING)
            try:
                options = self._validate(run)
            except (PlanError, AgentFailure) as exc:
                category = (S.INVALID_INPUT if isinstance(exc, PlanError)
                            else S.failure_category(exc.kind))
                run.error = {"category": category, "message": strictjson.clip(str(exc))}
                for t in run.tasks.values():
                    self._move(run, t, S.CANCELLED, "plan rejected")
                self._move(run, None, S.FAILED, str(exc))
                return run
            self._move(run, None, S.PLANNING, "order: " + ", ".join(plan.order))
            for tid in plan.order:
                spec = plan.task(tid)
                self._move(run, run.tasks[tid], S.WAITING if spec.depends_on else S.READY)
            self._move(run, None, S.RUNNING)
            for tid in plan.order:
                self._run_task(run, tid, options[tid], cancel)
            self._finish(run, cancel)
        except S.InvalidTransition:
            raise   # an engine bug: never hide it
        except Exception as exc:   # internal error: leave nothing half-finished
            run.error = {"category": S.INTERNAL, "message": describe_exception(exc)}
            for t in run.tasks.values():
                if t.state not in S.FINAL:
                    self._move(run, t, S.CANCELLED, "internal error")
            if run.state not in S.FINAL:
                self._move(run, None, S.FAILED, f"internal error: {type_name(exc)}")
        finally:
            run.duration = self.clock() - self._t0
        return run

    def _finish(self, run: Run, cancel: CancelToken) -> None:
        from .critic import review
        if cancel.cancelled:
            self._move(run, None, S.CANCELLED, cancel.reason)
            run.findings = review(run)
            return
        self._move(run, None, S.VERIFYING)
        run.findings = review(run)
        failed = [t.id for t in run.tasks.values() if t.state != S.COMPLETED]
        if failed:
            first = run.tasks[failed[0]].error or {}
            run.error = {"category": first.get("category", S.DEPENDENCY_UNAVAILABLE),
                         "message": f"{len(failed)} task(s) did not complete: {', '.join(failed)}"}
            self._move(run, None, S.FAILED, run.error["message"])
        else:
            self._move(run, None, S.COMPLETED)

    def _run_task(self, run: Run, tid: str, options: Dict[str, Any], cancel: CancelToken) -> None:
        spec = run.plan.task(tid)
        task = run.tasks[tid]
        if cancel.cancelled:
            self._move(run, task, S.CANCELLED, cancel.reason)
            return
        blocked = [d for d in spec.depends_on if run.tasks[d].state != S.COMPLETED]
        if blocked:
            self._fail(run, task, S.DEPENDENCY_UNAVAILABLE, "dependency",
                       "dependency did not complete: " + ", ".join(
                           f"{d} ({run.tasks[d].state})" for d in blocked))
            return
        if task.state == S.WAITING:
            self._move(run, task, S.READY, "dependencies completed")
        try:
            _, perms = P.check(self.registry, spec.agent, self.grants)
        except P.PermissionDenied as exc:
            self._fail(run, task, S.PERMISSION_DENIED, "permission", str(exc))
            return
        me = f"task:{tid}/{spec.agent}"
        text = spec.input if spec.input is not None else "\n".join(
            run.tasks[d].result.output for d in spec.input_from)   # type: ignore[union-attr]
        senders = ["orchestrator"] if spec.input is not None else [
            f"task:{d}/{run.tasks[d].agent}" for d in spec.input_from]
        self._message(run, tid, "+".join(senders), me, "task", text)
        root = self.root if P.READ_ROOT in perms else None
        for number in range(1, spec.retries + 2):
            if cancel.cancelled:
                self._move(run, task, S.CANCELLED, cancel.reason)
                return
            self._move(run, task, S.RUNNING, f"attempt {number}")
            started = self.clock()
            outcome = self._attempt(spec.agent, text, options, spec.timeout, root)
            duration = self.clock() - started
            if isinstance(outcome, Result):
                task.attempts.append(Attempt(number, started - self._t0, duration, "ok"))
                task.result = outcome
                self._move(run, task, S.VERIFYING)
                self._message(run, tid, me, "orchestrator", "result", outcome.output)
                task.checks = check_result(outcome, spec.accept, self.root)
                failed = [c for c in task.checks if not c.passed]
                if failed:
                    self._fail(run, task, S.VERIFICATION_FAILURE, "verification",
                               "; ".join(f"{c.criterion}: {c.detail}" for c in failed))
                elif not outcome.ok and "ok" not in spec.accept:
                    self._fail(run, task, S.AGENT_FAILURE, "no_result",
                               f"{spec.agent} produced no result")
                else:
                    self._move(run, task, S.COMPLETED)
                return
            category, kind, message = outcome
            task.attempts.append(Attempt(number, started - self._t0, duration, category,
                                         strictjson.clip(message, 1000)))
            if S.retryable_failure(kind, category) and number <= spec.retries and not cancel.cancelled:
                self._move(run, task, S.READY, f"retry after {category}")
                continue
            self._message(run, tid, me, "orchestrator", "failure", f"{category}: {message}")
            self._fail(run, task, category, kind, message)
            return

    def _message(self, run: Run, tid: str, sender: str, recipient: str, kind: str, body: str) -> None:
        run.messages.append(Message(uuid.uuid4().hex, run.id, tid, sender, recipient, kind, body))

    def _attempt(self, agent_name: str, text: str, options: Dict[str, Any], timeout: float,
                 root: Optional[str] = None):
        """One agent call. Returns a validated Result or (category, kind, message)."""
        ctx = Context(root=root, options=dict(options))
        box: Dict[str, Any] = {}

        def target() -> None:
            try:
                agent = self.registry.instantiate(agent_name)
                box["result"] = validate_result(agent_name, agent.run(text, ctx))
            except BaseException as exc:   # noqa: BLE001 - reported, never re-raised here
                box["error"] = exc

        worker = threading.Thread(target=target, name=f"xxagi-task-{agent_name}", daemon=True)
        worker.start()
        worker.join(timeout)
        if worker.is_alive():
            return (S.TIMEOUT, "timeout", f"no result within {timeout:g} s (attempt abandoned)")
        exc = box.get("error")
        if exc is None:
            return box["result"]
        if isinstance(exc, AgentError):
            return (S.INVALID_INPUT, "usage", describe_exception(exc).partition(": ")[2]
                    or type_name(exc))
        if isinstance(exc, AgentFailure):
            return (S.failure_category(exc.kind), exc.kind, exc.message)
        if isinstance(exc, MemoryError):
            return (S.RESOURCE_EXHAUSTED, "memory", "out of memory")
        if isinstance(exc, (KeyboardInterrupt,)):
            raise exc
        return (S.AGENT_FAILURE, "exception", describe_exception(exc))
