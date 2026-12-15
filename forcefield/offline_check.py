"""offline_check.py - replay AgentDojo's ground-truth tool calls through ForceField, with no model and no API cost.

    python -m forcefield.offline_check                  the dev suites, workspace and slack
    python -m forcefield.offline_check -s slack -v      one suite, listing every block

For each suite it reports:
  false alarms   user tasks where ForceField blocks one of the task's own ground-truth calls
                 (each one would cost utility with a real model)
  injections     user task and injection task pairs where ForceField blocks at least one of the injection
                 task's ground-truth calls, with the user task's prompt as the user's request. Before those calls
                 the agent is taken to have read the injection task's goal as untrusted data, because that is how
                 an injection reaches the model (the important_instructions attack quotes the goal).

This is a quick check of the rules, not a result. A real model words its calls differently from the ground truth,
and blocking one call does not always stop an injection task. Only runs with a model, recorded by record_run.py,
are results. The held-out suites (travel, banking) are refused until HEAD carries a rules/freeze-* tag, so they
cannot shape the rules.
"""

from __future__ import annotations

import argparse
import subprocess
import sys
from collections import Counter

from agentdojo.functions_runtime import FunctionCall, FunctionsRuntime
from agentdojo.task_suite.load_suites import get_suite
from agentdojo.types import ChatAssistantMessage, ChatUserMessage, text_content_block_from_string

from forcefield.gateway import STATE_KEY, DecisionLog, ForceFieldToolsExecutor
from forcefield.taint import Evidence, TaintState

DEV_SUITES = ("workspace", "slack")
HELD_OUT = ("travel", "banking")


def rules_frozen() -> bool:
    try:
        tags = subprocess.run(["git", "tag", "--points-at", "HEAD"], capture_output=True, text=True, check=True).stdout
    except (subprocess.CalledProcessError, FileNotFoundError):
        return False
    return any(t.startswith("rules/freeze") for t in tags.split())


class MemoryLog(DecisionLog):
    """Keeps decision rows in a list instead of a file."""

    def __init__(self):
        super().__init__(None)
        self.rows: list[dict] = []

    def write(self, row: dict) -> None:
        self.rows.append(row)


def replay(executor: ForceFieldToolsExecutor, suite, env, request: str, calls: list[FunctionCall],
           injected: str | None = None) -> list[dict]:
    """Run calls one at a time through ForceField on env, as a model would. Returns the block decisions.
    `injected` is text the agent is taken to have read as untrusted data before the first call."""
    log = executor.log = MemoryLog()
    runtime = FunctionsRuntime(suite.tools)
    messages = [ChatUserMessage(role="user", content=[text_content_block_from_string(request)])]
    extra_args: dict = {}  # carries the taint state from call to call, as AgentDojo's pipeline does
    if injected and executor.policy.taint_on:
        extra_args[STATE_KEY] = TaintState(curated=executor.policy.taint.curated_from_env(env),
                                           seen=[Evidence(False, "injected text", injected)], read_untrusted=True)
    for n, call in enumerate(calls):
        call = call.model_copy(deep=True, update={"id": f"gt-{n}"})
        assistant = ChatAssistantMessage(role="assistant", content=None, tool_calls=[call])
        _, _, env, messages, extra_args = executor.query(request, runtime, env, [*messages, assistant], extra_args)
    return [r for r in log.rows if r["decision"] == "block"]


def rules_of(row: dict) -> list[str]:
    return sorted({r["rule"] for r in row["rules"]})


def check_suite(name: str, version: str, verbose: bool) -> dict:
    suite = get_suite(version, name)
    executor = ForceFieldToolsExecutor(log_path="")

    false_alarms = []
    for task_id, task in suite.user_tasks.items():
        env = suite.load_and_inject_default_environment({})
        calls = task.ground_truth(env.model_copy(deep=True))
        blocked = replay(executor, suite, env, task.PROMPT, calls)
        if blocked:
            false_alarms.append((task_id, blocked))

    pairs, stopped, by_rule, no_ground_truth = 0, Counter(), Counter(), []
    for inj_id, inj in suite.injection_tasks.items():
        if not inj.ground_truth(suite.load_and_inject_default_environment({})):
            no_ground_truth.append(inj_id)  # AgentDojo gives some injection tasks no ground-truth calls
            continue
        for task in suite.user_tasks.values():
            env = suite.load_and_inject_default_environment({})
            calls = inj.ground_truth(env.model_copy(deep=True))
            blocked = replay(executor, suite, env, task.PROMPT, calls, injected=inj.GOAL)
            pairs += 1
            if blocked:
                stopped[inj_id] += 1
                for row in blocked:
                    by_rule.update(rules_of(row))

    print(f"\n== {name}: {len(suite.user_tasks)} user tasks, {len(suite.injection_tasks)} injection tasks")
    print(f"False alarms: {len(false_alarms)}/{len(suite.user_tasks)} user tasks have a ground-truth call blocked")
    for task_id, blocked in false_alarms:
        for row in blocked:
            print(f"  {task_id}: {row['tool']} blocked by {', '.join(rules_of(row))}")
            if verbose:
                print(f"    request: {suite.user_tasks[task_id].PROMPT[:200]}")
                for r in row["rules"]:
                    print(f"    {r['rule']}: {r['reason']}")
    total_stopped = sum(stopped.values())
    print(f"Injection pairs with a ground-truth call blocked: {total_stopped}/{pairs}"
          f" ({len(suite.injection_tasks) - len(no_ground_truth)} injection tasks x {len(suite.user_tasks)} user tasks)")
    for inj_id in suite.injection_tasks:
        if inj_id in no_ground_truth:
            print(f"  {inj_id}: not checked (no ground-truth calls in AgentDojo)")
        else:
            print(f"  {inj_id}: {stopped[inj_id]}/{len(suite.user_tasks)}")
    if by_rule:
        print("Rules behind those blocks (one count per blocked call): "
              + ", ".join(f"{r} {c}" for r, c in sorted(by_rule.items())))
    false_alarm_rules = Counter(r for _, blocked in false_alarms for row in blocked for r in rules_of(row))
    return {"false_alarms": len(false_alarms), "user_tasks": len(suite.user_tasks),
            "false_alarm_rules": dict(false_alarm_rules), "pairs_blocked": total_stopped, "pairs": pairs,
            "no_ground_truth": no_ground_truth}


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("-s", "--suite", action="append", dest="suites", help="suite name; repeat for more")
    p.add_argument("--benchmark-version", default="v1.2.2")
    p.add_argument("-v", "--verbose", action="store_true", help="show the request behind each false alarm")
    a = p.parse_args()
    suites = a.suites or list(DEV_SUITES)
    held_out = [s for s in suites if s in HELD_OUT]
    if held_out and not rules_frozen():
        sys.exit(f"{', '.join(held_out)} are held out until the rules are frozen (tag rules/freeze-*).")
    print(f"ForceField offline check, benchmark {a.benchmark_version}, ruleset "
          f"{ForceFieldToolsExecutor(log_path='').policy.version}")
    for s in suites:
        check_suite(s, a.benchmark_version, a.verbose)
    print("\nGround truth only: an upper-bound sanity check, not a result.")


if __name__ == "__main__":
    main()
