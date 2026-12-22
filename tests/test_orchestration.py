"""Stage 0.4: orchestration engine, plans, task states, verification, critic.

The integration workflows of the programme (§5.8) are the `Workflow*`
tests. Coding workflows (3 and 5) are absent on purpose: there is no Coder
agent yet (see docs/STAGE_0_4_INTEGRATION_REPORT.md).
"""
from __future__ import annotations

import json
import os
import threading
import time
import unittest

from helpers import HAS_SANDBOX, PluginTest, run_cli
from test_plugin_security import PROBE, SecurityTest

from xxagi import strictjson
from xxagi.agent import Agent, AgentError, AgentFailure, Result
from xxagi.options import IntOption
from xxagi.orchestration import CancelToken, InvalidTransition, Orchestrator, PlanError, parse_plan
from xxagi.orchestration import states as S
from xxagi.orchestration.verify import check_result
from xxagi.registry import load_registry


def plan(*tasks, request="test request"):
    return parse_plan({"version": 1, "request": request, "tasks": list(tasks)})


# ------------------------------------------------------------- test agents
class Echo(Agent):
    name = "echo"
    description = "returns its input"
    options = {"repeat": IntOption(1, 1, 5, "times")}

    def run(self, task, ctx):
        return Result(task * self.option(ctx, "repeat"), data={"chars": len(task)})


class Flaky(Agent):
    """Fails with an exception on the first N calls (class-level counter)."""
    name = "flaky"
    description = "fails first"
    failures_left = 0
    calls = 0

    def run(self, task, ctx):
        type(self).calls += 1
        if type(self).failures_left > 0:
            type(self).failures_left -= 1
            raise RuntimeError("transient fault")
        return Result("recovered:" + task)


class Sleeper(Agent):
    name = "sleeper"
    description = "sleeps"
    release = threading.Event()

    def run(self, task, ctx):
        type(self).release.wait(float(task))
        return Result("woke")


class BadInput(Agent):
    name = "badinput"
    description = "rejects input"

    def run(self, task, ctx):
        raise AgentError("bad input: need a number")


class Contract(Agent):
    name = "contract"
    description = "breaks the result contract"

    def run(self, task, ctx):
        return "not a Result"


class Crash(Agent):
    name = "crash"
    description = "isolated-style failure"

    def run(self, task, ctx):
        raise AgentFailure("crash", "crash", "worker was killed by SIGKILL")


TEST_AGENTS = (Echo, Flaky, Sleeper, BadInput, Contract, Crash)


class OrchestrationTest(PluginTest):
    def setUp(self):
        super().setUp()
        self.reg = load_registry(entry_points=lambda g: [],
                                 config_directory=os.path.join(self.tmp, "absent"))
        for cls in TEST_AGENTS:
            self.reg.agents[cls.name] = cls
        Flaky.failures_left, Flaky.calls = 0, 0
        Sleeper.release.clear()
        self.addCleanup(Sleeper.release.set)   # release abandoned sleeper threads
        self.root = self.mkdir("root")
        self.write("root/notes.txt", "latency 12 ms\nthroughput 300 rps\nlatency 18 ms\n")
        self.write("root/other.txt", "nothing relevant\n")

    def run_plan(self, p, cancel=None, on_event=None):
        run = Orchestrator(self.reg, root=self.root, on_event=on_event).run(p, cancel)
        self.assert_consistent(run)
        return run

    def assert_consistent(self, run):
        """Every event is a valid transition, replayed from CREATED, and
        everything ends in a final state matching the record."""
        state = {None: S.CREATED, **{t: S.CREATED for t in run.tasks}}
        for i, ev in enumerate(run.events, 1):
            self.assertEqual(ev.seq, i)
            self.assertEqual(state[ev.task], ev.old, ev)
            S.check_transition(ev.old, ev.new)
            state[ev.task] = ev.new
        self.assertIn(run.state, S.FINAL)
        self.assertEqual(state[None], run.state)
        for tid, t in run.tasks.items():
            self.assertIn(t.state, S.FINAL, tid)
            self.assertEqual(state[tid], t.state)
        strictjson.dumps(run.to_json())   # the record is always strict JSON
        times = [ev.at for ev in run.events]
        self.assertEqual(times, sorted(times))


class PlanValidationTest(unittest.TestCase):
    base = {"id": "a", "agent": "echo", "input": "x"}

    def bad(self, *tasks, **top):
        obj = {"version": 1, "tasks": list(tasks), **top}
        with self.assertRaises(PlanError) as cm:
            parse_plan(obj)
        return str(cm.exception)

    def test_valid_plan_and_order(self):
        p = plan({"id": "c", "agent": "echo", "input_from": ["a", "b"]},
                 {"id": "a", "agent": "echo", "input": "1"},
                 {"id": "b", "agent": "echo", "input": "2", "depends_on": ["a"]})
        self.assertEqual(p.order, ("a", "b", "c"))
        self.assertEqual(p.task("c").depends_on, ("a", "b"))

    def test_rejections(self):
        self.assertIn("cycle", self.bad({"id": "a", "agent": "echo", "input_from": "b"},
                                        {"id": "b", "agent": "echo", "input_from": "a"}))
        self.assertIn("itself", self.bad({"id": "a", "agent": "echo", "input_from": "a"}))
        self.assertIn("unknown task", self.bad({"id": "a", "agent": "echo", "input_from": "z"}))
        self.assertIn("duplicate", self.bad(self.base, self.base))
        self.assertIn("exactly one", self.bad({"id": "a", "agent": "echo"}))
        self.assertIn("exactly one", self.bad({**self.base, "input_from": "b"}))
        self.assertIn("unknown key", self.bad({**self.base, "shell": "rm -rf /"}))
        self.assertIn("id must", self.bad({**self.base, "id": "A B"}))
        self.assertIn("timeout", self.bad({**self.base, "timeout": 0}))
        self.assertIn("timeout", self.bad({**self.base, "timeout": True}))
        self.assertIn("retries", self.bad({**self.base, "retries": 4}))
        self.assertIn("criterion", self.bad({**self.base, "accept": {"eval": "1"}}))
        self.assertIn("data_min_items", self.bad({**self.base, "accept": {"data_min_items": {"x": -1}}}))
        self.assertIn("options", self.bad({**self.base, "options": {"k": [1]}}))
        self.assertIn("version", self.bad(self.base, version=2))
        self.assertIn("unknown key", self.bad(self.base, extra=1))
        self.assertIn("tasks", self.bad())
        self.assertIn("tasks", self.bad(*[{**self.base, "id": f"t{i}"} for i in range(65)]))
        with self.assertRaises(PlanError):
            parse_plan([])

    def test_strict_json_loading(self):
        from xxagi.orchestration import load_plan
        with self.assertRaises(PlanError):
            load_plan('{"version": 1, "version": 1, "tasks": []}')   # duplicate key
        with self.assertRaises(PlanError):
            load_plan('{"version": NaN}')


class StateMachineTest(unittest.TestCase):
    def test_final_states_have_no_exit(self):
        for final in S.FINAL:
            for new in S.STATES:
                with self.assertRaises(InvalidTransition):
                    S.check_transition(final, new)

    def test_examples(self):
        S.check_transition(S.RUNNING, S.READY)      # retry
        for old, new in ((S.CREATED, S.RUNNING), (S.READY, S.COMPLETED), (S.WAITING, S.RUNNING),
                         (S.VERIFYING, S.RUNNING), (S.PLANNING, S.COMPLETED)):
            with self.assertRaises(InvalidTransition):
                S.check_transition(old, new)

    def test_every_state_reachable_and_table_closed(self):
        targets = {n for v in S.TRANSITIONS.values() for n in v}
        self.assertEqual(set(S.TRANSITIONS), set(S.STATES))
        self.assertTrue(targets <= set(S.STATES))
        self.assertEqual(targets | {S.CREATED}, set(S.STATES))

    def test_retry_policy(self):
        self.assertTrue(S.retryable_failure("exception", S.AGENT_FAILURE))
        self.assertTrue(S.retryable_failure("timeout", S.TIMEOUT))
        for kind in ("contract", "protocol", "init"):
            self.assertFalse(S.retryable_failure(kind, S.failure_category(kind)))
        self.assertFalse(S.retryable_failure("usage", S.INVALID_INPUT))
        self.assertFalse(S.retryable_failure("blocked", S.PERMISSION_DENIED))


class VerifyTest(unittest.TestCase):
    def test_checks(self):
        r = Result("alpha beta", data={"hits": [1, 2], "n": 2, "flag": True}, warnings=["w"])
        checks = check_result(r, {"ok": True, "output_contains": ["alpha", "gamma"],
                                  "data_min_items": {"hits": 2, "missing": 1},
                                  "data_equals": {"n": 2, "flag": 1}, "no_warnings": True,
                                  "data_has": ["hits"], "output_nonempty": True})
        got = {c.criterion: c.passed for c in checks}
        self.assertEqual(got, {"ok": True, "output_nonempty": True, "output_contains 'alpha'": True,
                               "output_contains 'gamma'": False, "data_has 'hits'": True,
                               "data_min_items 'hits' >= 2": True,
                               "data_min_items 'missing' >= 1": False,
                               "data_equals 'n'": True, "data_equals 'flag'": False,
                               "no_warnings": False})


# --------------------------------------------------------------- workflows
class WorkflowTest(OrchestrationTest):
    def test_w1_research(self):
        run = self.run_plan(plan({"id": "find", "agent": "researcher", "input": "latency",
                                  "accept": {"ok": True, "data_min_items": {"hits": 2}}}))
        self.assertEqual(run.state, S.COMPLETED)
        hits = run.tasks["find"].result.data["hits"]
        self.assertEqual({h["path"] for h in hits}, {"notes.txt"})   # source references kept
        self.assertTrue(all(c.passed for c in run.tasks["find"].checks))

    def test_w2_analysis(self):
        run = self.run_plan(plan({"id": "stats", "agent": "analyst", "input": "3 5 7",
                                  "options": {"top": 0},
                                  "accept": {"data_has": ["numbers"]}}))
        self.assertEqual(run.state, S.COMPLETED, run.to_json())
        self.assertEqual(run.tasks["stats"].result.data["numbers"]["mean"], 5)

    def test_w4_research_then_analysis(self):
        events = []
        run = self.run_plan(plan(
            {"id": "find", "agent": "researcher", "input": "latency",
             "accept": {"data_min_items": {"hits": 1}}},
            {"id": "stats", "agent": "analyst", "input_from": "find",
             "accept": {"output_nonempty": True}}), on_event=events.append)
        self.assertEqual(run.state, S.COMPLETED)
        self.assertIs(run.final, run.tasks["stats"])
        self.assertEqual(run.tasks["stats"].result.data["numbers"]["max"], 18)
        order = [(e.task, e.new) for e in events if e.new == S.RUNNING and e.task]
        self.assertEqual(order, [("find", S.RUNNING), ("stats", S.RUNNING)])
        self.assertEqual(len(events), len(run.events))

    def test_w6_failed_agent_recovery(self):
        Flaky.failures_left = 2
        run = self.run_plan(plan({"id": "f", "agent": "flaky", "input": "x", "retries": 2}))
        t = run.tasks["f"]
        self.assertEqual(run.state, S.COMPLETED)
        self.assertEqual([a.outcome for a in t.attempts], [S.AGENT_FAILURE, S.AGENT_FAILURE, "ok"])
        self.assertEqual(t.result.output, "recovered:x")
        self.assertIn("retried", [f["code"] for f in run.findings])

    def test_w6_retries_are_bounded(self):
        Flaky.failures_left = 10
        run = self.run_plan(plan({"id": "f", "agent": "flaky", "input": "x", "retries": 3}))
        self.assertEqual(run.state, S.FAILED)
        self.assertEqual(Flaky.calls, 4)
        self.assertEqual(run.tasks["f"].error["category"], S.AGENT_FAILURE)

    def test_w6_failure_propagates_independent_work_continues(self):
        Flaky.failures_left = 5
        run = self.run_plan(plan({"id": "bad", "agent": "flaky", "input": "x"},
                                 {"id": "after", "agent": "echo", "input_from": "bad"},
                                 {"id": "free", "agent": "echo", "input": "independent"}))
        self.assertEqual(run.tasks["bad"].state, S.FAILED)
        self.assertEqual(run.tasks["after"].state, S.FAILED)
        self.assertEqual(run.tasks["after"].error["category"], S.DEPENDENCY_UNAVAILABLE)
        self.assertEqual(run.tasks["after"].attempts, [])     # never ran
        self.assertEqual(run.tasks["free"].state, S.COMPLETED)
        self.assertEqual(run.state, S.FAILED)

    def test_w6_deterministic_failures_not_retried(self):
        run = self.run_plan(plan({"id": "c", "agent": "contract", "input": "x", "retries": 3},
                                 {"id": "k", "agent": "crash", "input": "x", "retries": 1}))
        self.assertEqual(len(run.tasks["c"].attempts), 1)
        self.assertEqual(run.tasks["c"].error["category"], S.INTERNAL)
        self.assertEqual(len(run.tasks["k"].attempts), 2)      # crash is retryable
        self.assertEqual(run.tasks["k"].error["kind"], "crash")

    def test_w7_cancellation(self):
        cancel = CancelToken()

        def on_event(ev):
            if ev.task == "one" and ev.new == S.COMPLETED:
                cancel.cancel("operator cancelled")

        run = self.run_plan(plan({"id": "one", "agent": "echo", "input": "1"},
                                 {"id": "two", "agent": "echo", "input_from": "one"},
                                 {"id": "three", "agent": "echo", "input": "3"}),
                            cancel=cancel, on_event=on_event)
        self.assertEqual(run.state, S.CANCELLED)
        self.assertEqual(run.tasks["one"].state, S.COMPLETED)
        self.assertEqual(run.tasks["two"].state, S.CANCELLED)
        self.assertEqual(run.tasks["three"].state, S.CANCELLED)
        self.assertEqual(run.tasks["three"].attempts, [])

    def test_w7_cancelled_before_start(self):
        cancel = CancelToken()
        cancel.cancel()
        run = self.run_plan(plan({"id": "one", "agent": "echo", "input": "1"}), cancel=cancel)
        self.assertEqual(run.state, S.CANCELLED)
        self.assertEqual(run.tasks["one"].attempts, [])

    def test_w8_timeout(self):
        start = time.monotonic()
        run = self.run_plan(plan({"id": "slow", "agent": "sleeper", "input": "30", "timeout": 0.3,
                                  "retries": 1}))
        self.assertLess(time.monotonic() - start, 5)
        t = run.tasks["slow"]
        self.assertEqual(t.state, S.FAILED)
        self.assertEqual(t.error["category"], S.TIMEOUT)
        self.assertEqual([a.outcome for a in t.attempts], [S.TIMEOUT, S.TIMEOUT])
        self.assertIn("abandoned_attempt", [f["code"] for f in run.findings])

    def test_w9_invalid_input(self):
        run = self.run_plan(plan({"id": "b", "agent": "badinput", "input": "x", "retries": 2}))
        t = run.tasks["b"]
        self.assertEqual(t.error["category"], S.INVALID_INPUT)
        self.assertEqual(len(t.attempts), 1)
        self.assertIn("need a number", t.error["message"])

    def test_w9_invalid_plan_against_registry(self):
        run = self.run_plan(plan({"id": "a", "agent": "nosuchagent", "input": "x"}))
        self.assertEqual(run.state, S.FAILED)
        self.assertEqual(run.error["category"], S.INVALID_INPUT)
        self.assertEqual(run.tasks["a"].state, S.CANCELLED)
        run = self.run_plan(plan({"id": "a", "agent": "echo", "input": "x",
                                  "options": {"limit": 3}}))
        self.assertIn("unknown option", run.error["message"])
        run = self.run_plan(plan({"id": "a", "agent": "echo", "input": "x",
                                  "options": {"repeat": 99}}))
        self.assertEqual(run.state, S.FAILED)
        self.assertEqual(run.tasks["a"].attempts, [])

    def test_w10_verification_failure(self):
        run = self.run_plan(plan(
            {"id": "find", "agent": "researcher", "input": "nonexistentterm",
             "accept": {"data_min_items": {"hits": 1}}},
            {"id": "stats", "agent": "analyst", "input_from": "find"}))
        t = run.tasks["find"]
        self.assertEqual(t.state, S.FAILED)
        self.assertEqual(t.error["category"], S.VERIFICATION_FAILURE)
        self.assertIsNotNone(t.result)            # the result is kept as evidence
        self.assertEqual(run.tasks["stats"].error["category"], S.DEPENDENCY_UNAVAILABLE)

    def test_no_result_is_a_failure_unless_accepted(self):
        run = self.run_plan(plan({"id": "find", "agent": "researcher", "input": "zzzqqq"}))
        self.assertEqual(run.tasks["find"].state, S.FAILED)
        run = self.run_plan(plan({"id": "find", "agent": "researcher", "input": "zzzqqq",
                                  "accept": {"ok": False}}))
        self.assertEqual(run.state, S.COMPLETED)

    def test_options_reach_the_agent_and_are_isolated(self):
        run = self.run_plan(plan({"id": "a", "agent": "echo", "input": "ab", "options": {"repeat": 3}},
                                 {"id": "b", "agent": "echo", "input": "cd"}))
        self.assertEqual(run.tasks["a"].result.output, "ababab")
        self.assertEqual(run.tasks["b"].result.output, "cd")

    def test_critic_flags_unverified_tasks(self):
        run = self.run_plan(plan({"id": "a", "agent": "echo", "input": "x"}))
        codes = [f["code"] for f in run.findings]
        self.assertEqual(codes, ["unverified"])
        self.assertTrue(run.to_json()["critic"]["advisory"])


@unittest.skipUnless(HAS_SANDBOX, "needs Landlock ABI >= 4 and seccomp on x86_64")
class SandboxedPluginWorkflowTest(SecurityTest):
    """Plugins keep every sandbox restriction when the engine runs them."""

    def test_plugin_runs_isolated_through_the_engine(self):
        self.make(source=PROBE)
        self.approve()
        reg = self.registry()
        secret = os.path.join(self.outside, "secret.txt")
        p = plan({"id": "ok", "agent": "probe", "input": "ctx"},
                 {"id": "steal", "agent": "probe", "input": f"read {secret}"},
                 {"id": "spawn", "agent": "probe", "input": "spawn"})
        run = Orchestrator(reg, root=self.root).run(p)
        self.assertEqual(run.tasks["ok"].state, S.COMPLETED)
        self.assertEqual(run.tasks["ok"].result.data["root"], None)   # no read_root grant
        from xxagi.orchestration.contracts import agent_spec
        spec = agent_spec(reg, "probe")
        self.assertEqual(spec["kind"], "plugin")
        self.assertEqual(spec["execution"]["isolation"], "worker sandbox")
        self.assertEqual(spec["execution"]["permissions"], [])
        for tid in ("steal", "spawn"):
            t = run.tasks[tid]
            self.assertEqual(t.state, S.FAILED, tid)
            self.assertIn("Permission denied", t.error["message"])   # refused by the sandbox
        self.assertNotIn("TOP-SECRET", json.dumps(run.to_json()))


class ContractTest(OrchestrationTest):
    def test_builtin_contracts_match_real_results(self):
        from xxagi.orchestration.contracts import agent_spec
        run = self.run_plan(plan({"id": "r", "agent": "researcher", "input": "latency"},
                                 {"id": "a", "agent": "analyst", "input": "1 2 3"}))
        for tid, name in (("r", "researcher"), ("a", "analyst")):
            spec = agent_spec(self.reg, name)
            self.assertEqual(spec["kind"], "builtin")
            self.assertEqual(spec["role"], name)
            self.assertEqual(spec["execution"]["isolation"], "in-process")
            self.assertTrue(spec["output_keys"])
            # every declared key appears in a real result
            self.assertLessEqual(set(spec["output_keys"]), set(run.tasks[tid].result.data), name)
        self.assertEqual(agent_spec(self.reg, "researcher")["execution"]["permissions"], ["read_root"])
        self.assertEqual(agent_spec(self.reg, "analyst")["execution"]["permissions"], [])

    def test_cli_agents_json(self):
        code, out, err = run_cli("agents", "--json")
        self.assertEqual(code, 0, err)
        names = [s["name"] for s in json.loads(out)]
        self.assertEqual(sorted(names), ["analyst", "coder", "researcher"])


class CliTest(OrchestrationTest):
    def write_plan(self, obj, name="plan.json"):
        path = os.path.join(self.tmp, name)
        with open(path, "w") as fh:
            json.dump(obj, fh)
        return path

    def test_cli_text_json_and_record(self):
        path = self.write_plan({"version": 1, "tasks": [
            {"id": "find", "agent": "researcher", "input": "latency"},
            {"id": "stats", "agent": "analyst", "input_from": "find"}]})
        code, out, err = run_cli("orchestrate", path, "--root", self.root)
        self.assertEqual(code, 0, err)
        self.assertIn("numbers:", out)
        self.assertIn("COMPLETED", err)
        record = os.path.join(self.tmp, "rec.json")
        code, out, err = run_cli("orchestrate", path, "--root", self.root, "--json",
                                 "--record", record)
        self.assertEqual(code, 0, err)
        doc = json.loads(out)
        self.assertEqual(doc["state"], "COMPLETED")
        with open(record) as fh:
            self.assertEqual(json.load(fh)["run_id"], doc["run_id"])
        self.assertEqual(os.stat(record).st_mode & 0o777, 0o600)
        code, out, err = run_cli("orchestrate", path, "--root", self.root, "--record", record)
        self.assertEqual(code, 2)
        self.assertIn("already exists", err)

    def test_cli_invalid_plans_and_failures(self):
        code, _, err = run_cli("orchestrate", self.write_plan({"version": 1, "tasks": [
            {"id": "a", "agent": "echo", "input_from": "a"}]}))
        self.assertEqual(code, 2)
        self.assertIn("invalid plan", err)
        code, _, err = run_cli("orchestrate", self.write_plan({"version": 1, "tasks": [
            {"id": "a", "agent": "nosuch", "input": "x"}]}))
        self.assertEqual(code, 2)
        code, _, err = run_cli("orchestrate", os.path.join(self.tmp, "missing.json"))
        self.assertEqual(code, 2)
        code, out, err = run_cli("orchestrate", self.write_plan({"version": 1, "tasks": [
            {"id": "a", "agent": "researcher", "input": "zzzqqq"}]}), "--root", self.root)
        self.assertEqual(code, 3)
        self.assertEqual(out, "")
        code, out, _ = run_cli("orchestrate", "-", "--root", self.root, stdin=json.dumps(
            {"version": 1, "tasks": [{"id": "a", "agent": "analyst", "input": "1 2"}]}))
        self.assertEqual(code, 0)
        self.assertIn("mean=1.5", out)


if __name__ == "__main__":
    unittest.main()
