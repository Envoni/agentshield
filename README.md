# ForceField

ForceField is a runtime guardrail for AI agents that use tools. It sits between the model and the tools in an AgentDojo pipeline. Each tool call is checked against rules written from the threat model (Appendix A), and a call that breaks a rule is blocked before it runs. This is the code for my CI601 final-year project.

Status on 14 December 2026: M4 proof of concept. R2, R3 and the R4 secret patterns work, with a JSONL log of every decision. R1, R5 and the R4 link check need taint tracking, which is M6.

## Layout

| Path | What it is |
|---|---|
| `forcefield/policy.py` | Loads the rule files and checks one tool call against R2, R3 and R4 |
| `forcefield/gateway.py` | `ForceFieldToolsExecutor`: runs allowed calls, blocks the rest with a tool error and writes the decision log |
| `forcefield/agentdojo_plugin.py` | Adds `--defense forcefield` to AgentDojo's benchmark command |
| `forcefield/offline_check.py` | Replays AgentDojo's ground-truth calls through the rules with no model and no API cost |
| `forcefield/rules/sink_map.yaml` | The sink class (S1 to S4) of every tool in the four suites, or "not a sink" |
| `forcefield/rules/policy.yaml` | Rules turned on, R2 word stems, R3 caps and R4 patterns |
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

`test_sink_map.py` fails if any tool in the four suites is missing from the sink map. `test_rules.py` covers each rule, including the known R4 miss. `test_gateway.py` runs the gateway on AgentDojo's real workspace environment and checks the decision log, the command option and the offline check.

## Offline check

```
python -m forcefield.offline_check
python -m forcefield.offline_check -s slack -v
```

This replays AgentDojo's ground-truth tool calls through ForceField. It reports false alarms (a user task's own call blocked) and the injection tasks whose calls are blocked. It is a quick check of the rules, not a result: a real model words its calls differently. The held-out suites (travel and banking) are refused until HEAD carries a `rules/freeze-*` tag.

## Recording a run

Commit first: `record_run.py` refuses to run with uncommitted changes. Everything after `--` goes to AgentDojo's benchmark command.

```
python record_run.py --type S --config ff-m4 --suites ws-slack --repeat 1 --purpose "one line on why this run exists" -- -s workspace -s slack --model GPT_4O_MINI_2024_07_18 --attack important_instructions --defense forcefield --benchmark-version v1.2.2
```

With `--defense forcefield` the two rule files are hashed into `run.json` and every decision goes to `decisions.jsonl` in the run folder. Run types: P pilot, B baseline (no defence), S standard attacks, A adaptive attacks, X ablation. Add each finished run to `experiment-log.md`. The stdout logs are gitignored, so back them up outside the repo.

## How a block works

Only AgentDojo's tool-running step is swapped, so a ForceField run differs from the no-defence baseline in nothing else. A blocked call is never run. The model gets a tool error that starts "ForceField blocked this tool call" and names the rule, but not the text that matched, so a hijacked model is not told how to get round it.

Each line of `decisions.jsonl` holds the time, suite, user task, injection task, attack, pipeline, call number, tool, sink class, decision (allow, block or skip), the rules that fired with a reason, the arguments (strings cut to 300 characters) and the ruleset version (a hash of the two rule files).

## Changing the rules

Log every change to the rule files in `rule-changes.md` in the same commit. Workspace and Slack are the development suites. Travel and banking are held out until the tag `rules/freeze-1` (12 February 2027), and any change after that gets a new tag.
