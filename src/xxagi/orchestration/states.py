"""Task states, valid transitions and error categories (Stage 0.4).

One table serves both levels:
* a *run* (one request): CREATED -> VALIDATING -> PLANNING -> RUNNING ->
  VERIFYING -> COMPLETED, or FAILED / CANCELLED;
* a *task* (one agent call): CREATED -> WAITING (dependencies pending) or
  READY -> RUNNING -> VERIFYING -> COMPLETED, or FAILED / CANCELLED. A failed
  attempt that may be retried goes RUNNING -> READY.

Anything else raises InvalidTransition, so a bug can't leave a task in an
inconsistent state silently. COMPLETED, FAILED and CANCELLED are final.
"""
from __future__ import annotations

from typing import Dict, FrozenSet

CREATED, VALIDATING, PLANNING, READY, RUNNING = "CREATED", "VALIDATING", "PLANNING", "READY", "RUNNING"
WAITING, VERIFYING, COMPLETED, FAILED, CANCELLED = "WAITING", "VERIFYING", "COMPLETED", "FAILED", "CANCELLED"
STATES = (CREATED, VALIDATING, PLANNING, READY, RUNNING, WAITING, VERIFYING, COMPLETED, FAILED,
          CANCELLED)
FINAL: FrozenSet[str] = frozenset((COMPLETED, FAILED, CANCELLED))

TRANSITIONS: Dict[str, FrozenSet[str]] = {
    CREATED: frozenset((VALIDATING, WAITING, READY, FAILED, CANCELLED)),
    VALIDATING: frozenset((PLANNING, FAILED, CANCELLED)),
    PLANNING: frozenset((RUNNING, FAILED, CANCELLED)),
    WAITING: frozenset((READY, FAILED, CANCELLED)),
    READY: frozenset((RUNNING, FAILED, CANCELLED)),
    RUNNING: frozenset((VERIFYING, READY, FAILED, CANCELLED)),
    VERIFYING: frozenset((COMPLETED, FAILED, CANCELLED)),
    COMPLETED: frozenset(),
    FAILED: frozenset(),
    CANCELLED: frozenset(),
}

# Error categories (programme §10.3). Every failure carries exactly one.
INVALID_INPUT = "invalid_input"
PERMISSION_DENIED = "permission_denied"
RESOURCE_EXHAUSTED = "resource_exhausted"
TIMEOUT = "timeout"
DEPENDENCY_UNAVAILABLE = "dependency_unavailable"
AGENT_FAILURE = "agent_failure"
MODEL_FAILURE = "model_failure"
STORAGE_FAILURE = "storage_failure"
VERIFICATION_FAILURE = "verification_failure"
INTERNAL = "internal"
CATEGORIES = (INVALID_INPUT, PERMISSION_DENIED, RESOURCE_EXHAUSTED, TIMEOUT, DEPENDENCY_UNAVAILABLE,
              AGENT_FAILURE, MODEL_FAILURE, STORAGE_FAILURE, VERIFICATION_FAILURE, INTERNAL)
# Only failures that another attempt could plausibly change are retried.
RETRYABLE: FrozenSet[str] = frozenset((TIMEOUT, AGENT_FAILURE))

# AgentFailure.kind -> category. "exception" and "crash" are agent faults
# that may be transient; a contract or protocol violation is deterministic.
_FAILURE_KINDS = {
    "timeout": TIMEOUT,
    "crash": AGENT_FAILURE,
    "exception": AGENT_FAILURE,
    "init": AGENT_FAILURE,
    "contract": INTERNAL,
    "protocol": INTERNAL,
    "sandbox": PERMISSION_DENIED,
    "blocked": PERMISSION_DENIED,
    "unavailable": DEPENDENCY_UNAVAILABLE,
    "model": MODEL_FAILURE,
}


def failure_category(kind: str) -> str:
    return _FAILURE_KINDS.get(kind, AGENT_FAILURE)


def retryable_failure(kind: str, category: str) -> bool:
    """Contract and protocol violations are never retried, whatever the category."""
    return category in RETRYABLE and kind not in ("contract", "protocol", "init")


class InvalidTransition(Exception):
    """A state change the table above doesn't allow."""


def check_transition(current: str, new: str) -> None:
    if new not in TRANSITIONS.get(current, frozenset()):
        raise InvalidTransition(f"invalid transition {current} -> {new}")
