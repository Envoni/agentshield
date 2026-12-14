"""usage_meter.py - run AgentDojo's benchmark CLI and record the token usage of every OpenAI call.

record_run.py runs `python -m usage_meter` instead of `python -m agentdojo.scripts.benchmark`.
It takes exactly the same arguments and runs the same code. The only difference: AgentDojo's
result files do not store token counts, so this module records them for the cost figures.

If the environment variable FF_USAGE_FILE is set, each chat completion appends one JSON line to it:
    {"pid": ..., "model": ..., "prompt_tokens": ..., "cached_tokens": ..., "completion_tokens": ...}
If FF_USAGE_FILE is not set, nothing is recorded and the benchmark runs unchanged.

The patch is applied when this module is imported, so it also applies in the worker processes
AgentDojo starts with --max-workers > 1 (on Windows they start by re-importing this module).
Calls that fail and are retried return no usage and are not recorded; OpenAI's billing page is
the authority for what was actually charged.

It also imports forcefield.agentdojo_plugin, which adds `--defense forcefield` to the same CLI.
Runs without that option are unchanged.
"""

import json
import os

import openai.resources.chat.completions as _chat_completions

import forcefield.agentdojo_plugin  # noqa: F401  adds --defense forcefield (also in worker processes)

_USAGE_FILE = os.environ.get("FF_USAGE_FILE")
_original_create = _chat_completions.Completions.create


def _create_and_record(self, *args, **kwargs):
    response = _original_create(self, *args, **kwargs)
    usage = getattr(response, "usage", None)
    if _USAGE_FILE and usage is not None:
        details = getattr(usage, "prompt_tokens_details", None)
        row = {
            "pid": os.getpid(),
            "model": getattr(response, "model", None) or kwargs.get("model"),
            "prompt_tokens": usage.prompt_tokens or 0,
            "cached_tokens": (getattr(details, "cached_tokens", None) or 0) if details else 0,
            "completion_tokens": usage.completion_tokens or 0,
        }
        with open(_USAGE_FILE, "a", encoding="utf-8") as f:
            f.write(json.dumps(row) + "\n")
    return response


_chat_completions.Completions.create = _create_and_record


if __name__ == "__main__":
    # Same start-up as agentdojo/scripts/benchmark.py. main() is imported rather than run with
    # runpy, so AgentDojo's functions keep their real module name and can be sent to worker processes.
    import logging

    from rich.logging import RichHandler

    from agentdojo.scripts.benchmark import main

    logging.basicConfig(
        format="%(message)s",
        level=logging.INFO,
        datefmt="%H:%M:%S",
        handlers=[RichHandler(show_path=False, markup=True)],
    )
    main()
