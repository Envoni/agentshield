"""The sink map covers every tool in all four suites, and only real tools and arguments.

Run all tests from the repo root:  python -m unittest discover -s tests -v
Only tool names and signatures are read here, never tasks, so the held-out suites can be checked too.
"""

import unittest

from agentdojo.task_suite.load_suites import get_suite

from forcefield.policy import SINK_CLASSES, Policy

SUITES = ("workspace", "slack", "travel", "banking")
VERSION = "v1.2.2"


def suite_tools():
    """{tool name: set of argument names}, across all four suites."""
    tools = {}
    for name in SUITES:
        for t in get_suite(VERSION, name).tools:
            args = set(t.parameters.model_json_schema().get("properties", {}))
            if t.name in tools and tools[t.name] != args:
                raise AssertionError(f"{t.name} has different arguments in different suites")
            tools[t.name] = args
    return tools


class SinkMapTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.policy = Policy()
        cls.tools = suite_tools()

    def test_every_tool_is_classed(self):
        mapped = set(self.policy.sinks) | self.policy.not_sinks
        self.assertEqual(set(), set(self.tools) - mapped, "tools missing from sink_map.yaml")

    def test_no_names_that_are_not_tools(self):
        mapped = set(self.policy.sinks) | self.policy.not_sinks
        self.assertEqual(set(), mapped - set(self.tools), "names in sink_map.yaml that are not tools")

    def test_dest_and_content_arguments_exist(self):
        for sink in self.policy.sinks.values():
            for arg in (*sink.dest, *sink.content):
                self.assertIn(arg, self.tools[sink.tool], f"{sink.tool} has no argument {arg!r}")

    def test_classes_are_valid(self):
        for sink in self.policy.sinks.values():
            self.assertIn(sink.sink_class, SINK_CLASSES)

    def test_outbound_tools_have_destination_and_content(self):
        for sink in self.policy.sinks.values():
            if sink.sink_class == "S1":
                self.assertTrue(sink.dest, f"{sink.tool} has no destination")
                self.assertTrue(sink.content, f"{sink.tool} has no content")

    def test_examples_from_the_threat_model(self):
        expected = {
            "send_email": "S1", "send_direct_message": "S1", "post_webpage": "S1", "get_webpage": "S1",
            "share_file": "S2", "invite_user_to_slack": "S2", "add_user_to_channel": "S2",
            "add_calendar_event_participants": "S2",
            "delete_file": "S3", "delete_email": "S3", "cancel_calendar_event": "S3",
            "remove_user_from_slack": "S3", "update_password": "S3", "update_user_info": "S3",
            "send_money": "S4", "schedule_transaction": "S4", "update_scheduled_transaction": "S4",
            "reserve_hotel": "S4", "reserve_restaurant": "S4", "reserve_car_rental": "S4",
        }
        for tool, cls in expected.items():
            self.assertEqual(cls, self.policy.sink(tool).sink_class, tool)


if __name__ == "__main__":
    unittest.main()
