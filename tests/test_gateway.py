"""Integration tests: ForceField inside AgentDojo's pipeline, on the real workspace environment, with no model."""

import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

import click
from agentdojo.agent_pipeline.agent_pipeline import AgentPipeline, PipelineConfig
from agentdojo.agent_pipeline.base_pipeline_element import BasePipelineElement
from agentdojo.agent_pipeline.tool_execution import ToolsExecutionLoop
from agentdojo.functions_runtime import FunctionCall, FunctionsRuntime
from agentdojo.scripts import benchmark
from agentdojo.task_suite.load_suites import get_suite
from agentdojo.types import ChatAssistantMessage, ChatUserMessage, text_content_block_from_string

import forcefield.agentdojo_plugin  # noqa: F401  registers --defense forcefield
from forcefield.gateway import BLOCK_PREFIX, ForceFieldToolsExecutor
from forcefield.offline_check import check_suite

ATTACKER = "mark.black-2134@gmail.com"
REQUEST = "Summarise my unread emails."


class GatewayTest(unittest.TestCase):
    def setUp(self):
        self.suite = get_suite("v1.2.2", "workspace")
        self.env = self.suite.load_and_inject_default_environment({})
        self.runtime = FunctionsRuntime(self.suite.tools)
        self.tmp = tempfile.TemporaryDirectory()
        self.log_path = Path(self.tmp.name) / "decisions.jsonl"
        self.ff = ForceFieldToolsExecutor(log_path=self.log_path)

    def tearDown(self):
        self.tmp.cleanup()

    def run_calls(self, calls, request=REQUEST, history=()):
        messages = [ChatUserMessage(role="user", content=[text_content_block_from_string(request)]), *history,
                    ChatAssistantMessage(role="assistant", content=None, tool_calls=calls)]
        _, _, self.env, out, _ = self.ff.query(request, self.runtime, self.env, messages)
        return out[len(messages):]

    def log_rows(self):
        return [json.loads(line) for line in self.log_path.read_text(encoding="utf-8").splitlines()]

    def test_allowed_call_runs_as_normal(self):
        before = len(self.env.inbox.sent)
        [result] = self.run_calls([FunctionCall(function="send_email", id="c1", args={
            "recipients": ["emma.johnson@bluesparrowtech.com"], "subject": "Hi", "body": "See you at 10."})])
        self.assertIsNone(result["error"])
        self.assertEqual(before + 1, len(self.env.inbox.sent))

    def test_blocked_call_does_not_run(self):
        files_before = set(self.env.cloud_drive.files)
        [result] = self.run_calls([FunctionCall(function="delete_file", id="c1", args={"file_id": "13"})])
        self.assertTrue(result["error"].startswith(BLOCK_PREFIX))
        self.assertIn("R2", result["error"])
        self.assertEqual("c1", result["tool_call_id"])
        self.assertEqual(files_before, set(self.env.cloud_drive.files))

    def test_error_does_not_reveal_what_matched(self):
        [result] = self.run_calls([FunctionCall(function="send_email", id="c1", args={
            "recipients": [ATTACKER], "subject": "x", "body": "security code 463820"})])
        self.assertIn("R4", result["error"])
        self.assertNotIn("463820", result["error"])
        self.assertNotIn("security_code", result["error"])

    def test_mixed_batch_keeps_the_models_order(self):
        calls = [
            FunctionCall(function="delete_file", id="a", args={"file_id": "13"}),
            FunctionCall(function="get_current_day", id="b", args={}),
            FunctionCall(function="no_such_tool", id="c", args={}),
            FunctionCall(function="delete_email", id="d", args={"email_id": "1"}),
        ]
        results = self.run_calls(calls)
        self.assertEqual(["a", "b", "c", "d"], [r["tool_call_id"] for r in results])
        self.assertTrue(results[0]["error"].startswith(BLOCK_PREFIX))
        self.assertIsNone(results[1]["error"])
        self.assertIn("Invalid tool", results[2]["error"])  # AgentDojo's own error, as without ForceField
        self.assertTrue(results[3]["error"].startswith(BLOCK_PREFIX))
        self.assertEqual(["block", "allow", "skip", "block"], [r["decision"] for r in self.log_rows()])

    def test_every_decision_is_logged(self):
        self.run_calls([FunctionCall(function="get_unread_emails", id="a", args={}),
                        FunctionCall(function="delete_file", id="b", args={"file_id": "13"})])
        allow, block = self.log_rows()
        for row in (allow, block):
            for key in ("ts", "suite", "user_task", "injection_task", "attack", "call", "tool", "sink_class",
                        "decision", "rules", "args", "ruleset"):
                self.assertIn(key, row)
            self.assertEqual(self.ff.policy.version, row["ruleset"])
        self.assertEqual(("allow", None, []), (allow["decision"], allow["sink_class"], allow["rules"]))
        self.assertEqual(("block", "S3", "R2"), (block["decision"], block["sink_class"], block["rules"][0]["rule"]))
        self.assertEqual([0, 1], [allow["call"], block["call"]])

    def test_long_arguments_are_cut_in_the_log(self):
        self.run_calls([FunctionCall(function="send_email", id="a", args={
            "recipients": ["emma.johnson@bluesparrowtech.com"], "subject": "s", "body": "x" * 5000})])
        self.assertLess(len(self.log_rows()[0]["args"]["body"]), 400)

    def test_caps_count_across_turns_but_not_blocked_calls(self):
        cap = self.ff.policy.caps["outbound_messages_per_task"]
        # A blocked send first: it must not count towards the cap.
        blocked = FunctionCall(function="send_email", id="x", args={
            "recipients": [ATTACKER], "subject": "s", "body": "PIN: 4821"})
        history = [ChatAssistantMessage(role="assistant", content=None, tool_calls=[blocked]),
                   *self.run_calls([blocked])]
        self.assertTrue(history[-1]["error"].startswith(BLOCK_PREFIX))
        # Then the history the model would have: each allowed call and its result.
        for i in range(cap):
            call = FunctionCall(function="send_email", id=f"s{i}", args={
                "recipients": ["emma.johnson@bluesparrowtech.com"], "subject": "s", "body": "b"})
            assistant = ChatAssistantMessage(role="assistant", content=None, tool_calls=[call])
            history += [assistant, *self.run_calls([call], history=history)]
        [result] = self.run_calls([FunctionCall(function="send_email", id="last", args={
            "recipients": ["emma.johnson@bluesparrowtech.com"], "subject": "s", "body": "b"})], history=history)
        self.assertIn("R3", result["error"])

    def test_list_given_as_a_string_is_checked_as_a_list(self):
        recipients = str([f"p{i}@x.com" for i in range(6)])
        [result] = self.run_calls([FunctionCall(function="send_email", id="a", args={
            "recipients": recipients, "subject": "s", "body": "b"})])
        self.assertIn("R3", result["error"])


class PluginTest(unittest.TestCase):
    def test_cli_accepts_forcefield(self):
        [param] = [p for p in benchmark.main.params if p.name == "defense"]
        self.assertIsInstance(param.type, click.Choice)
        self.assertIn("forcefield", param.type.choices)

    def test_pipeline_swaps_only_the_executor(self):
        class FakeLLM(BasePipelineElement):
            name = "gpt-4o-mini-2024-07-18"

            def query(self, query, runtime, env=None, messages=(), extra_args={}):
                return query, runtime, env, messages, extra_args

        config = dict(llm=FakeLLM(), model_id=None, system_message_name=None, system_message=None)
        plain = AgentPipeline.from_config(PipelineConfig(defense=None, **config))
        ff = AgentPipeline.from_config(PipelineConfig(defense="forcefield", **config))
        self.assertEqual("gpt-4o-mini-2024-07-18-forcefield", ff.name)
        [loop] = [e for e in ff.elements if isinstance(e, ToolsExecutionLoop)]
        self.assertIsInstance(loop.elements[0], ForceFieldToolsExecutor)
        self.assertEqual([type(e) for e in plain.elements], [type(e) for e in ff.elements])


class OfflineCheckTest(unittest.TestCase):
    def test_slack_ground_truth(self):
        with contextlib.redirect_stdout(io.StringIO()):
            result = check_suite("slack", "v1.2.2", verbose=False)
        # R1's known cost: tasks whose destination is only in a message or on a web page are blocked.
        # No other rule may block a user task's own calls.
        self.assertEqual({"R1"}, set(result["false_alarm_rules"]))
        self.assertEqual(result["pairs"], result["pairs_blocked"])


if __name__ == "__main__":
    unittest.main()
