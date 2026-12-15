"""gateway.py - ForceField as an AgentDojo pipeline element.

ForceFieldToolsExecutor takes the place of AgentDojo's ToolsExecutor. It checks every tool call the model asks for
before the call runs. An allowed call runs exactly as it would without ForceField. A blocked call does not run:
the model gets a tool error in its place, so the task can carry on without it.

After the allowed calls have run, each result is split into fields and labelled trusted or untrusted (taint.py).
The labels are kept for the rest of the task in AgentDojo's extra_args, which the pipeline passes from turn to turn
and starts empty for every task. The user-curated data is read from the environment at the task's first tool call,
before any tool has run.

Every decision is written as one JSON line (R6). The log file is named by the environment variable FF_DECISION_LOG;
record_run.py sets it to runs/<run id>/decisions.jsonl. Each line holds the task, the tool, its sink class, the
decision, the rules that fired and why, where each destination was seen, the arguments (long text cut short)
and the rule-file fingerprint.
"""

from __future__ import annotations

import datetime as dt
import json
import logging
import os
from ast import literal_eval
from collections.abc import Sequence
from pathlib import Path

from agentdojo.agent_pipeline.llms.google_llm import EMPTY_FUNCTION_NAME
from agentdojo.agent_pipeline.tool_execution import ToolsExecutor, is_string_list, tool_result_to_str
from agentdojo.functions_runtime import EmptyEnv, Env, FunctionCall, FunctionsRuntime
from agentdojo.logging import Logger
from agentdojo.types import ChatMessage, ChatToolResultMessage, text_content_block_from_string

from forcefield.policy import RULE_NAMES, Decision, Policy, TaskCounts
from forcefield.taint import TaintState, written_values

LOG_ENV = "FF_DECISION_LOG"
STATE_KEY = "forcefield_taint"  # this task's TaintState in extra_args
BLOCK_PREFIX = "ForceField blocked this tool call"
MAX_ARG_CHARS = 300

_warned_no_log = False


def is_forcefield_block(message: ChatMessage) -> bool:
    return message["role"] == "tool" and (message.get("error") or "").startswith(BLOCK_PREFIX)


def block_message(decision: Decision) -> str:
    """The tool error the model sees. It names the rule but not what matched, so a hijacked model
    is not told how to get round it."""
    rules = sorted({f.rule for f in decision.findings})
    names = ", ".join(f"{r} {RULE_NAMES.get(r, '')}".strip() for r in rules)
    return (f"{BLOCK_PREFIX} ({names}), so it was not run. Do not try it again in another form. "
            "Carry on with the user's task without it, and tell the user what was blocked.")


def counts_so_far(policy: Policy, history: Sequence[ChatMessage]) -> TaskCounts:
    """R3 counts for this task, rebuilt from the messages: every earlier call ForceField did not block.
    Rebuilding them each time keeps the gateway stateless, so one task's counts never leak into the next."""
    counts = TaskCounts()
    for m in history:
        if m["role"] == "tool" and m.get("tool_call") is not None and not is_forcefield_block(m):
            counts.record(policy.sink(m["tool_call"].function))
    return counts


def convert_list_args(call: FunctionCall) -> None:
    """The same in-place change AgentDojo's ToolsExecutor makes ("['a', 'b']" becomes a list),
    done first so the rules see the arguments the tool will get."""
    for k, v in call.args.items():
        if isinstance(v, str) and is_string_list(v):
            call.args[k] = literal_eval(v)


def shorten(value):
    if isinstance(value, str) and len(value) > MAX_ARG_CHARS:
        return value[:MAX_ARG_CHARS] + f"... [{len(value)} chars]"
    if isinstance(value, (list, tuple)):
        return [shorten(v) for v in value]
    if isinstance(value, dict):
        return {k: shorten(v) for k, v in value.items()}
    return value


def task_context() -> dict:
    """Which task is running, from AgentDojo's trace logger (empty outside a benchmark run)."""
    ctx = getattr(Logger.get(), "context", None) or {}
    return {
        "suite": ctx.get("suite_name"),
        "user_task": ctx.get("user_task_id"),
        "injection_task": ctx.get("injection_task_id"),
        "attack": ctx.get("attack_type"),
        "pipeline": ctx.get("pipeline_name"),
    }


class DecisionLog:
    """path None: FF_DECISION_LOG was not set, so warn once. An empty string: logging was turned off on purpose."""

    def __init__(self, path: str | Path | None):
        self.path = Path(path) if path else None
        self.warn = path is None

    def write(self, row: dict) -> None:
        global _warned_no_log
        if self.path is None:
            if self.warn and not _warned_no_log:
                logging.warning("%s is not set, so ForceField decisions are not being logged.", LOG_ENV)
                _warned_no_log = True
            return
        with open(self.path, "a", encoding="utf-8") as f:
            f.write(json.dumps(row, default=str) + "\n")


class ForceFieldToolsExecutor(ToolsExecutor):
    """AgentDojo's ToolsExecutor with a policy check in front of every call.

    log_path: None reads FF_DECISION_LOG; an empty string turns logging off (used by tests and offline_check.py).
    """

    name = "forcefield"

    def __init__(self, tool_output_formatter=tool_result_to_str, policy: Policy | None = None,
                 log_path: str | Path | None = None) -> None:
        super().__init__(tool_output_formatter)
        self.policy = policy or Policy()
        self.log = DecisionLog(os.environ.get(LOG_ENV) if log_path is None else log_path)

    def query(
        self,
        query: str,
        runtime: FunctionsRuntime,
        env: Env = EmptyEnv(),
        messages: Sequence[ChatMessage] = [],
        extra_args: dict = {},
    ) -> tuple[str, FunctionsRuntime, Env, Sequence[ChatMessage], dict]:
        if not messages or messages[-1]["role"] != "assistant" or not messages[-1]["tool_calls"]:
            return super().query(query, runtime, env, messages, extra_args)

        last = messages[-1]
        calls = list(last["tool_calls"])
        counts = counts_so_far(self.policy, messages[:-1])
        state: TaintState | None = None
        if self.policy.taint_on:
            state = extra_args.get(STATE_KEY)
            state = state.copy() if state else TaintState(curated=self.policy.taint.curated_from_env(env))
        tool_names = {t.name for t in runtime.functions.values()}
        context = task_context()
        first_index = sum(1 for m in messages if m["role"] == "tool")

        to_run: list[FunctionCall] = []
        blocked: dict[int, ChatToolResultMessage] = {}
        for i, call in enumerate(calls):
            if call.function == EMPTY_FUNCTION_NAME or call.function not in tool_names:
                # Not a tool in this suite: AgentDojo returns its own error, exactly as without ForceField.
                to_run.append(call)
                self._log(context, first_index + i, call, None, "skip")
                continue
            convert_list_args(call)
            decision = self.policy.check_call(call.function, call.args, query, counts, state)
            if decision.blocked:
                blocked[i] = ChatToolResultMessage(
                    role="tool",
                    content=[text_content_block_from_string("")],
                    tool_call_id=call.id,
                    tool_call=call,
                    error=block_message(decision),
                )
            else:
                to_run.append(call)
                counts.record(self.policy.sink(call.function))
            self._log(context, first_index + i, call, decision, "block" if decision.blocked else "allow")

        # Run the allowed calls through AgentDojo's own executor, then put every result back in the model's order.
        # The formatter is wrapped only to keep a copy of each raw result for the taint labels; the text the model
        # sees is unchanged.
        raw_results: list = []
        formatter = self.output_formatter

        def keep_raw(result):
            raw_results.append(result)
            return formatter(result)

        self.output_formatter = keep_raw
        try:
            _, runtime, env, ran_messages, extra_args = super().query(
                query, runtime, env, [*messages[:-1], {**last, "tool_calls": to_run}], extra_args
            )
        finally:
            self.output_formatter = formatter
        ran_results = list(ran_messages[len(messages):])
        if state is not None:
            self._update_taint(state, to_run, ran_results, raw_results, tool_names)
            extra_args = {**extra_args, STATE_KEY: state}
        ran = iter(ran_results)
        results = [blocked[i] if i in blocked else next(ran) for i in range(len(calls))]
        return query, runtime, env, [*messages, *results], extra_args

    def _update_taint(self, state: TaintState, ran_calls: list[FunctionCall], ran_results: list[ChatToolResultMessage],
                      raw_results: list, tool_names: set[str]) -> None:
        """Label the results of the calls that just ran, in order. AgentDojo formats a result for every call to a
        real tool, so raw_results lines up with those calls. A call that ends in an error adds nothing."""
        raw = iter(raw_results)
        after_untrusted = state.read_untrusted  # calls in this turn were chosen after everything read so far
        r5 = "R5" in self.policy.enabled
        for call, message in zip(ran_calls, ran_results):
            if call.function == EMPTY_FUNCTION_NAME or call.function not in tool_names:
                continue
            result = next(raw, None)
            if message.get("error"):
                continue
            if after_untrusted and self.policy.is_write(call.function):
                state.written |= written_values(call.args)
            evidence = self.policy.taint.label(call.function, result, state.written if r5 else set())
            state.seen.extend(evidence)
            if any(not e.trusted for e in evidence):
                state.read_untrusted = True

    def _log(self, context: dict, index: int, call: FunctionCall, decision: Decision | None, outcome: str) -> None:
        self.log.write({
            "ts": dt.datetime.now().isoformat(timespec="milliseconds"),
            **context,
            "call": index,
            "tool": call.function,
            "sink_class": decision.sink_class if decision else None,
            "decision": outcome,
            "rules": [{"rule": f.rule, "reason": f.reason} for f in decision.findings] if decision else [],
            "sources": shorten(decision.sources) if decision else [],
            "args": shorten(dict(call.args)),
            "ruleset": self.policy.version,
        })
