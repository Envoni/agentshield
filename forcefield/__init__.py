"""ForceField: a guardrail gateway that checks every tool call an AgentDojo agent makes before it runs.

policy.py            the rules (R1 to R5) as plain functions
taint.py             coarse taint tracking: labels every tool-result field trusted or untrusted
gateway.py           the AgentDojo pipeline element that applies the rules, keeps the taint state and logs
                     every decision (R6)
agentdojo_plugin.py  registers `--defense forcefield` with AgentDojo's benchmark script
offline_check.py     replays AgentDojo's ground-truth calls through ForceField, with no model and no API cost
rules/               the sink map, the policy file and the taint file; every change is logged in rule-changes.md
"""

__version__ = "0.2.0"  # M6 prototype: R1 to R5 with coarse taint tracking, R6 log
