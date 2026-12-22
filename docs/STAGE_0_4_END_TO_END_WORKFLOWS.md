# Stage 0.4: end-to-end engineering workflows

## The workflow as implemented

The mission's target flow maps onto the existing engine. There is no
second orchestrator.

| Target step | Implementation |
|---|---|
| Request validation | `parse_plan` (plan) and `Coder` `parse_task` (task); both reject before anything runs |
| Project inspection | `researcher` task (optional) and the Coder's bounded inspection |
| Task planning | Plan graph (orchestration) and the model's validated plan (Coder) |
| Coder agent / authorized changes | `coder` task; edits limited to `authorized_files`, applied to a copy |
| Sandboxed test runner | `TestRunnerClient` → worker sandbox |
| Test analysis / revision | The Coder's bounded revision loop (`max_revisions` ≤ 3) |
| Critic / review | `orchestration.critic.review`: advisory findings in the run record, **not independent verification** |
| Verification | Task `accept` criteria, including `files_exist`, `files_modified`, `only_files`, `tests_passed`, `original_unchanged` |
| Final result | Run record (`xx orchestrate --json` / `--record`) |

**Task states:** as before. `CREATED`, `VALIDATING`, `PLANNING`, `READY`,
`RUNNING`, `WAITING`, `VERIFYING`, `COMPLETED`, `FAILED`, `CANCELLED`.

## Permissions (enforced by the engine)

| Component | Permissions | Enforced by |
|---|---|---|
| Orchestrator | `dispatch`, `read_results` | the engine itself |
| Coder | `read_root`, `edit_workspace_copy`, `submit_tests`, `call_model` | engine check before dispatch; the Coder never writes the original; the test runner validates its requests |
| Test runner | `read_workspace`, `write_workspace_copy` | request validation (any other permission refused) and the worker sandbox |
| Researcher | `read_root` | engine check; root withheld without it |
| Analyst | none | engine check; no root in its context |
| Critic | `read_results` | runs inside the engine on the record; no file access |
| Verifier (`accept` criteria) | `read_results` | the same, plus `os.path.isfile` under `--root` for `files_exist` |
| Plugins | the grants in their trust record | the worker sandbox |

**What the engine checks before each task.** The agent's declared
permissions (never what it claims at run time) must lie within its role's
ceiling and within the run's grants (`xx orchestrate --grant`; default:
all). Otherwise the task fails with `permission_denied` and does not run.

**Honest limit:** built-in agents run in the CLI process. The engine
withholds what it controls (the root), but in-process code is trusted
code.

## Messages

Every hand-over is recorded in `run.messages`:
- `id`, `run_id`, `task_id`;
- `sender`, `recipient` (`orchestrator` or `task:<id>/<agent>`);
- `kind` (`task`, `result` or `failure`);
- `body`, clipped to 2,000 characters in the record, and `body_chars`.

The engine sets every identity field. Agent output is only ever a body.
Malformed results are rejected by `validate_result` (category `internal`,
kind `contract`).

## Workflows and their tests

Every workflow is an automated test in `tests/test_coder.py`. The Coder
uses `MockProvider`, and the tests run in the **real** sandboxed test
runner.

| # | Workflow | Test | What is checked |
|---|---|---|---|
| 1 | Basic coding | `test_workflow1_basic_coding` | inspect, plan, edit, sandboxed tests (2 run, passed), patch, original unchanged, `.env` never shown to the model |
| 2 | Failed-test recovery | `test_workflow2_failed_test_recovery`, `test_workflow2_recovery_is_bounded_and_never_reports_success` | the failure is captured, fed back as untrusted data, corrected and re-tested. When revisions run out: `failed`, the remaining failures are listed, never `succeeded` |
| 3 | Invalid task | `TaskValidationTest.test_invalid_tasks`, `test_workflow3_invalid_task_through_orchestration` | 17 malformed tasks are rejected with a reason; the model is never called; `invalid_input`, not retried; workspace unchanged |
| 4 | Security boundary | `test_workflow4_security_boundary`, `test_relevant_files_are_read_only_context`, `test_permission_not_granted`, `test_role_ceiling`, `test_identity_spoofing_has_no_effect` | an edit to a test file is rejected; path traversal is rejected; a hostile created test is contained by the sandbox; each rejection is recorded in `attempts`; missing grants and role violations are refused; spoofed identity has no effect |
| 5 | Timeout | `test_workflow5_timeout` | the infinite loop is killed (`timeout`), not revised, cleaned up; original unchanged |
| 6 | Full orchestration | `test_workflow6_full_orchestration` | researcher → coder → analyst; 6 verification checks pass; critic findings in the record; messages carry the right identities |
| 7 | Provider unavailable | `test_workflow7_provider_unavailable` (and `xx orchestrate` without `XXAGI_MODEL_PROVIDER`) | a structured `dependency_unavailable` failure; one attempt even with `retries: 2`; no result, no claim; original unchanged |

## Running workflow 6 by hand

`docs/examples/coder_workflow.json` is a full plan. Without a provider it
demonstrates workflow 7:

```bash
xx orchestrate docs/examples/coder_workflow.json --root PROJECT
```

With no provider configured:
- the exit code is 3;
- the `code` task fails with `dependency_unavailable`;
- `review` fails as a dependency.

With `XXAGI_MODEL_PROVIDER=anthropic` and a key, it would call the real
API. That is **unverified** and costs money: run it only with
authorization.
