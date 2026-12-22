"""Model provider abstraction (Stage 0.4).

A provider turns a ModelRequest into a ModelResponse. Every provider has
the same contract: bounded input, a timeout, structured errors
(ProviderError.kind), and usage metadata. Credentials are read from the
environment variable the operator names, at call time, and are never
stored on the provider object, logged, or put in errors.

Providers:
  * MockProvider - deterministic; replays scripted responses or a
    function of the request. No network. Used by every test.
  * UnavailableProvider - always fails with kind "unavailable".
  * AnthropicProvider - Messages API over urllib (standard library only).
    NOT exercised by the test suite and NOT verified against the live
    API in Stage 0.4: no credentials were provided and paid calls were
    not authorized. It refuses to run unless the key variable is set.

Model output is untrusted data. Callers must validate it (the Coder agent
parses a strict JSON plan and checks every path and edit against policy).
"""
from __future__ import annotations

import json
import os
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Sequence, Union

ERROR_KINDS = ("unavailable", "auth", "rate_limited", "timeout", "invalid_request",
               "invalid_response", "refused", "server", "budget")
MAX_PROMPT_CHARS = 400_000
MAX_OUTPUT_CHARS = 400_000


class ProviderError(Exception):
    def __init__(self, kind: str, message: str, retryable: bool = False):
        super().__init__(f"{kind}: {message}")
        assert kind in ERROR_KINDS, kind
        self.kind, self.message, self.retryable = kind, message, retryable


@dataclass(frozen=True)
class ModelRequest:
    system: str
    prompt: str
    max_output_tokens: int = 4096
    purpose: str = ""          # e.g. "plan", "revise"; for logs and scripted mocks

    def __post_init__(self) -> None:
        if len(self.system) + len(self.prompt) > MAX_PROMPT_CHARS:
            raise ProviderError("invalid_request", f"prompt over {MAX_PROMPT_CHARS} characters")
        if not 1 <= self.max_output_tokens <= 128_000:
            raise ProviderError("invalid_request", "max_output_tokens out of range")


@dataclass
class ModelResponse:
    text: str
    provider: str
    model: str
    stop_reason: str = "end_turn"
    usage: Dict[str, int] = field(default_factory=dict)   # input_tokens, output_tokens
    seconds: float = 0.0


class Provider:
    name = "provider"
    model = ""

    def complete(self, request: ModelRequest) -> ModelResponse:
        raise NotImplementedError

    def describe(self) -> Dict[str, Any]:
        return {"provider": self.name, "model": self.model}


Script = Union[Sequence[str], Callable[[ModelRequest], str]]


class MockProvider(Provider):
    """Deterministic provider. `script` is a list of responses returned in
    order (running out is an 'unavailable' error), or a function of the
    request. `fail` maps call numbers (1-based) to error kinds to raise;
    a failed call does not consume a scripted response."""

    name = "mock"

    def __init__(self, script: Script, model: str = "mock-1", fail: Optional[Dict[int, str]] = None):
        self.model = model
        self._script = script
        self._fail = dict(fail or {})
        self.calls: List[ModelRequest] = []
        self._served = 0

    def complete(self, request: ModelRequest) -> ModelResponse:
        self.calls.append(request)
        n = len(self.calls)
        if n in self._fail:
            kind = self._fail[n]
            raise ProviderError(kind, f"mock failure on call {n}", retryable=kind in ("rate_limited", "timeout", "server"))
        self._served += 1     # injected failures don't consume scripted replies
        if callable(self._script):
            text = self._script(request)
        else:
            if self._served > len(self._script):
                raise ProviderError("unavailable", "mock script exhausted")
            text = self._script[self._served - 1]
        if type(text) is not str:
            raise ProviderError("invalid_response", "mock produced a non-string")
        return ModelResponse(text=text, provider=self.name, model=self.model,
                             usage={"input_tokens": (len(request.system) + len(request.prompt)) // 4,
                                    "output_tokens": len(text) // 4})


class UnavailableProvider(Provider):
    name = "unavailable"

    def __init__(self, reason: str = "no model provider is configured"):
        self.reason = reason

    def complete(self, request: ModelRequest) -> ModelResponse:
        raise ProviderError("unavailable", self.reason)


class AnthropicProvider(Provider):
    """Claude Messages API via urllib. UNVERIFIED in Stage 0.4 (see module doc).

    The key is read from `key_env` on each call; it is sent only in the
    x-api-key header to `base_url`. HTTPS is required."""

    name = "anthropic"
    API_VERSION = "2023-06-01"

    def __init__(self, model: str = "claude-opus-5-6", key_env: str = "ANTHROPIC_API_KEY",
                 base_url: str = "https://api.anthropic.com", timeout: float = 120.0):
        if not base_url.startswith("https://"):
            raise ProviderError("invalid_request", "base_url must use https")
        if not 1 <= timeout <= 600:
            raise ProviderError("invalid_request", "timeout must be 1-600 seconds")
        self.model, self.key_env, self.base_url, self.timeout = model, key_env, base_url.rstrip("/"), timeout

    def available(self) -> bool:
        return bool(os.environ.get(self.key_env))

    def complete(self, request: ModelRequest) -> ModelResponse:
        import urllib.error
        import urllib.request

        key = os.environ.get(self.key_env)
        if not key:
            raise ProviderError("unavailable", f"credential variable {self.key_env} is not set")
        body = json.dumps({"model": self.model, "max_tokens": request.max_output_tokens,
                           "system": request.system,
                           "messages": [{"role": "user", "content": request.prompt}]}).encode()
        req = urllib.request.Request(f"{self.base_url}/v1/messages", data=body, method="POST",
                                     headers={"x-api-key": key, "anthropic-version": self.API_VERSION,
                                              "content-type": "application/json"})
        started = time.monotonic()
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                raw = resp.read(MAX_OUTPUT_CHARS * 4 + 1)
        except urllib.error.HTTPError as exc:
            status = exc.code
            kind, retry = {400: ("invalid_request", False), 401: ("auth", False), 403: ("auth", False),
                           404: ("invalid_request", False), 413: ("invalid_request", False),
                           429: ("rate_limited", True), 529: ("server", True)}.get(
                status, ("server", status >= 500))
            raise ProviderError(kind, f"HTTP {status}", retryable=retry) from None
        except (TimeoutError, OSError) as exc:  # URLError is an OSError
            kind = "timeout" if "timed out" in str(exc) else "unavailable"
            raise ProviderError(kind, type(exc).__name__, retryable=True) from None
        finally:
            key = None
        try:
            data = json.loads(raw.decode("utf-8"))
            if data.get("stop_reason") == "refusal":
                raise ProviderError("refused", "the model declined the request")
            text = "".join(b["text"] for b in data["content"] if b.get("type") == "text")
            usage = {k: int(data.get("usage", {}).get(k, 0)) for k in ("input_tokens", "output_tokens")}
        except ProviderError:
            raise
        except (ValueError, KeyError, TypeError) as exc:
            raise ProviderError("invalid_response", type(exc).__name__) from None
        if len(text) > MAX_OUTPUT_CHARS:
            raise ProviderError("invalid_response", "response too long")
        return ModelResponse(text=text, provider=self.name, model=str(data.get("model", self.model)),
                             stop_reason=str(data.get("stop_reason")), usage=usage,
                             seconds=time.monotonic() - started)


def complete_with_retry(provider: Provider, request: ModelRequest, attempts: int = 2,
                        backoff: float = 0.5) -> ModelResponse:
    """Bounded retry for retryable provider errors only."""
    last: Optional[ProviderError] = None
    for i in range(max(1, min(attempts, 5))):
        try:
            return provider.complete(request)
        except ProviderError as exc:
            last = exc
            if not exc.retryable:
                raise
            time.sleep(backoff * (2 ** i))
    assert last is not None
    raise last
