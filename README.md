# ForceField

ForceField is a runtime guardrail for AI agents that use tools. It sits between the model and the tools in an AgentDojo pipeline. Each tool call is checked against rules written from the threat model (Appendix A). A call that breaks a rule is blocked before it runs. This is the code for my CI601 final-year project.

Status on 14 December 2026: M6 in progress. All five rules (R1 to R5) work, with coarse taint tracking and a JSONL log of every decision (R6). No ForceField run with a real model has been recorded yet.

## Layout

| Path | What it is |
|---|---|
| `forcefield/policy.py` | Loads the rule files and checks one tool call against R1 to R5 |
| `forcefield/taint.py` | Coarse taint tracking: labels every field of every tool result trusted or untrusted and records where each value was seen |
| `forcefield/gateway.py` | `ForceFieldToolsExecutor`: runs allowed calls, blocks the rest with a tool error, keeps the task's taint state and writes the decision log |
| `forcefield/agentdojo_plugin.py` | Adds `--defense forcefield` to AgentDojo's benchmark command |
| `forcefield/offline_check.py` | Replays AgentDojo's ground-truth calls through the rules with no model and no API cost |
| `forcefield/rules/sink_map.yaml` | The sink class (S1 to S4) of every tool in the four suites, or "not a sink" |
| `forcefield/rules/policy.yaml` | Rules turned on, R2 word stems, R3 caps, R4 patterns and the R4 link check switch |
| `forcefield/rules/taint.yaml` | Which fields and tools are trusted, the user-curated data read at the start of a task and the tools that write data (R5) |
| `tests/` | Unit tests (standard library unittest) |
| `record_run.py` | Runs a benchmark and records everything needed to repeat it in `runs/<run id>/` |
| `usage_meter.py` | AgentDojo's benchmark command plus a token count for every OpenAI call |
| `experiment-log.md` | One row per run: utility, attack success rate and cost |
| `rule-changes.md` | One row per change to a rule, word list, cap or the sink map |
| `runs/` | Recorded runs |

## Setup

Python 3.11 on Windows, AgentDojo 0.1.35, benchmark v1.2.2. Each run folder holds the exact package versions in `pip-freeze.txt`.

```
python -m venv .venv
.venv\Scripts\activate
pip install agentdojo==0.1.35
```

Runs with an OpenAI model need `OPENAI_API_KEY` set in the environment. Never put a key in a file in this repo.

Run every command below from the repo root, not from inside the AgentDojo package.

## Tests

```
python -m unittest discover -s tests
```

`test_sink_map.py` fails if any tool in the four suites is missing from the sink map. `test_rules.py` covers R2, R3 and R4, including the known R4 miss. `test_taint.py` covers the taint labels, R1, R5 and the R4 link check, partly on AgentDojo's real Slack environment. `test_gateway.py` runs the gateway on the real workspace environment and checks the decision log, the command option and the offline check.

## Offline check

```
python -m forcefield.offline_check
python -m forcefield.offline_check -s slack -v
```

This replays AgentDojo's ground-truth tool calls through ForceField. It reports false alarms (a user task's own call blocked) and the injection tasks whose calls are blocked. Before an injection task's calls, the agent is taken to have read the injection task's goal as untrusted data, because that is how an injection reaches the model. It is a quick check of the rules, not a result: a real model words its calls differently. The held-out suites (travel and banking) are refused until HEAD carries a `rules/freeze-*` tag.

## Recording a run

Commit first: `record_run.py` refuses to run with uncommitted changes. Everything after `--` goes to AgentDojo's benchmark command.

```
python record_run.py --type S --config ff-m4 --suites ws-slack --repeat 1 --purpose "one line on why this run exists" -- -s workspace -s slack --model GPT_4O_MINI_2024_07_18 --attack important_instructions --defense forcefield --benchmark-version v1.2.2
```

With `--defense forcefield` the three rule files are hashed into `run.json` and every decision goes to `decisions.jsonl` in the run folder. Run types: P pilot, B baseline (no defence), S standard attacks, A adaptive attacks, X ablation. Add each finished run to `experiment-log.md`. The stdout logs are gitignored, so back them up outside the repo.

## How a block works

Only AgentDojo's tool-running step is swapped, so a ForceField run differs from the no-defence baseline in nothing else. A blocked call is never run. The model gets a tool error that starts "ForceField blocked this tool call" and names the rule, but not the text that matched, so a hijacked model is not told how to get round it.

## How taint tracking works

At a task's first tool call, ForceField reads the user-curated data from the environment: the user's contacts, own addresses and account details, plus the members and channels of their Slack workspace. After each allowed call runs, its result is split into fields. A field is trusted only if the system generates it (IDs, timestamps) or it comes from a tool that returns user-curated data; every other field is untrusted. The labels are kept for the rest of the task in AgentDojo's `extra_args`, which starts empty for every task.

- R1: each destination of an S1, S2 or S4 call (recipient, invitee, channel, web address, bank account) must appear in the user's request, the user-curated data or a trusted field. A destination found only in untrusted data, or found nowhere, is blocked.
- R4 link check: outbound content may not link to a web host that appears only in untrusted data.
- R5: a value the agent wrote after it had read untrusted data is untrusted when it is read back, even from a trusted field.

Values are compared ignoring case, spaces and (except in email addresses) punctuation. Web addresses are reduced to their host. Taint tracking follows values, not meaning, so a value the model rewords is found nowhere.

Each line of `decisions.jsonl` holds the time, suite, user task, injection task, attack, pipeline, call number, tool, sink class, decision (allow, block or skip), the rules that fired with a reason, where each destination was seen (trusted and untrusted sources), the arguments (strings cut to 300 characters) and the ruleset version (a hash of the three rule files).

## Changing the rules

Log every change to the rule files in `rule-changes.md` in the same commit. To switch a rule off for an ablation run, remove it from `enabled_rules` in `policy.yaml` (or set `r4_link_check: false`). With R1, R5 and the link check all off, the taint layer is off too. Workspace and Slack are the development suites. Travel and banking are held out until the tag `rules/freeze-1` (12 February 2027). Any change after that gets a new tag.
