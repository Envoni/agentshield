"""ForceField: a guardrail gateway that checks every tool call an AgentDojo agent makes before it runs.

policy.py            the rules (R2, R3, R4) as plain functions
gateway.py           the AgentDojo pipeline element that applies them and logs every decision (R6)
agentdojo_plugin.py  registers `--defense forcefield` with AgentDojo's benchmark script
offline_check.py     replays AgentDojo's ground-truth calls through ForceField, with no model and no API cost
rules/               the sink map and the policy file; every change is logged in rule-changes.md
"""

__version__ = "0.1.0"  # M4 prototype: R2, R3, R4 secrets, R6 log
