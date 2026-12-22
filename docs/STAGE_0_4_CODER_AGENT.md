# Stage 0.4: Coder agent and model providers

**What it is.** A controlled pipeline. A model plans the edits; the Coder
validates them, applies them to a disposable copy, verifies them in the
sandboxed test runner, and returns a reviewable patch.

**What it is not, yet: a fully operational AI coding agent.**
- **Default configuration:** no model provider is configured, so every
  task fails with `dependency_unavailable`.
- **Tests:** a deterministic mock provider replays scripted plans.
- **Real provider:** an Anthropic Messages API adapter exists, but is
  **BLOCKED / unverified**. No credentials were available and no paid
  calls were authorized.

## Identity and contract

`xx agents --json` shows the entry below. The contract is the existing
`Agent.run(task, ctx) -> Result`.

| Field | Value |
|---|---|
| name / role | `coder` / `coder` |
| permissions | `read_root`, `edit_workspace_copy`, `submit_tests`, `call_model` (not the test runner's own `read_workspace` / `write_workspace_copy`) |
| input | A strict-JSON task object (below) |
| output keys | `status`, `objective`, `plan`, `implementation_summary`, `files_inspected`, `project_summary`, `remaining_failures`, `known_limitations`, `verification_status`, `attempts`, `changes`, `patch`, `patch_truncated`, `tests`, `tests_executed`, `tests_passed`, `provider`, `usage`, `original_unchanged` |
| errors | Invalid task: `AgentError` (`invalid_input`). Provider unavailable or `auth`: `AgentFailure` kind `unavailable` (`dependency_unavailable`). Other provider errors: kind `model` (`model_failure`). Neither is retried by the engine |
| timeout | The orchestration task timeout; each test run has its own (task `test.timeout`, at most 600 s) |
| workspace | `--root`, the project. Read only; never written |
| model provider | `XXAGI_MODEL_PROVIDER` (unset: unavailable; `anthropic`: the adapter, key from `ANTHROPIC_API_KEY`, model from `XXAGI_MODEL`, default `claude-opus-5-6`) |

## Task

```json
{"objective": "make add() return the sum",
 "authorized_files": ["calc/__init__.py"],
 "relevant_files": ["tests/test_calc.py"],
 "requirements": ["keep the signature"], "constraints": [], "deliverables": [],
 "acceptance_criteria": ["tests pass"], "optional": ["add a docstring"],
 "may_create": false,
 "test": {"framework": "unittest", "start_dir": "tests", "timeout": 60},
 "max_revisions": 2}
```

**Required fields:** `objective` and `authorized_files`. Unknown fields,
duplicate keys, and paths that are absolute or contain `..` are rejected
before anything runs.

**Rules for files:**
- **Never editable:** credentials (`.env`, keys, …), version-control
  paths, and symlinks.
- **Missing authorized files:** need `may_create: true`.
- **`relevant_files`:** read-only context. They are shown to the model,
  never editable.

**Revisions:** `max_revisions` is 0–3.

## Pipeline

1. **Inspection (bounded).**
   - The model gets a listing of names only: at most 500, secrets
     excluded.
   - It also gets a classification by name (`project_summary`: tests,
     configuration, dependencies, documentation, source).
   - It gets the text of the authorized and relevant files: 64 KiB each,
     256 KiB in total.
2. **Plan.** The model replies with strict JSON.
   - Required: `understanding`, `steps`, `edits`.
   - Optional: `files_to_inspect`, `files_to_change`, `dependencies`,
     `risks`, `test_strategy`, `acceptance`.
   - **Validated against the task:**
     - `files_to_change` must lie within `authorized_files`;
     - every edit must target an authorized file, and one listed in
       `files_to_change` when that list is given;
     - `create` is allowed only with `may_create`;
     - no other keys and no other actions.
3. **Edits.** Search and replace (`old` must occur exactly once) or
   create, applied to a private copy, all or nothing. A rejected plan is
   recorded in `attempts[n].rejected` and sent back to the model as text.
4. **Test.** Through `TestRunnerClient`: submit, execution id, result.
   - The runner is authorized only for this run's private parent
     directory.
   - The model cannot choose the framework, limits or paths.
5. **Revision.** Only when the tests ran and failed (or found no tests).
   - The failures are sent to the model as delimited untrusted data,
     with the current file contents.
   - Timeouts, sandbox errors, resource limits and rejections end the
     loop: editing can't fix them.
6. **Report.**
   - **Changes** come from file hashes, copy before versus after, never
     from the model's claims.
   - **Unexpected changes** (outside `authorized_files`) fail the run.
   - **The original** is re-hashed; a change there fails the run.
   - **`succeeded`** only if the tests were executed and passed.
     `Result.ok` equals that.
   - **Deliverable:** `patch`, a unified diff against the original.
     Applying it is a separate, reviewed step: the Coder never writes to
     the project.

## Providers (`src/xxagi/providers.py`)

| Provider | Purpose | Network |
|---|---|---|
| `MockProvider(script)` | Deterministic: a list of replies or a function of the request; injectable failures | none |
| `UnavailableProvider` | Always `unavailable` | none |
| `AnthropicProvider` | Messages API over `urllib`: `POST /v1/messages`, `x-api-key`, `anthropic-version: 2023-06-01`; text blocks joined; `refusal` becomes kind `refused` | HTTPS only; **unverified** |

**Every provider has the same contract:**
- a `ModelRequest`, bounded to 400,000 characters;
- a `ModelResponse` with text, provider, model, `stop_reason` and usage;
- a `ProviderError(kind, retryable)`, with kinds `unavailable`, `auth`,
  `rate_limited`, `timeout`, `invalid_request`, `invalid_response`,
  `refused`, `server` and `budget`.

**Retries:** `complete_with_retry` retries retryable errors only, bounded.

**Credentials:**
- read from the named environment variable at call time;
- never stored on the object, logged, or placed in errors;
- never committed.

**Tests:** never construct a live request. The adapter test checks that a
missing key fails with `unavailable` before any connection.

## Distinguishing modes

| Mode | How to tell |
|---|---|
| Mock | `data.provider.provider == "mock"`; `known_limitations[0]` says "mock provider: scripted plans" |
| Real model | `provider == "anthropic"`. **Not exercised in Stage 0.4** |
| Unavailable | The task fails with `dependency_unavailable`; no patch, no claim |

## Tests

`tests/test_coder.py` has 26 tests:
- providers;
- task and plan validation;
- read-only context;
- workflows 1–7;
- permissions and identity;
- the verification criteria.

The Coder workflow tests drive the real sandboxed test runner. They prove
the pipeline's controls, **not the quality of any model's code**.

## Known limitations

- **No real model was used.** Real provider integration is BLOCKED.
- **Edits:** text search and replace or create only. No deletes, renames
  or binary files.
- **Applying the patch** is not automated.
- **Model context** is bounded. Large files are truncated and noted.
- **Frameworks:** unittest and the syntax check only. See the test-runner
  document.
- **No independent review.** Self-review is not independent verification.
