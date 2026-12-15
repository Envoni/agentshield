"""record_run.py - run an AgentDojo benchmark and record everything needed to reproduce it.

Put this in the root of the ForceField repo, activate the venv, and run it from there (one line), e.g.:

    python record_run.py --type B --config nodef --suites ws-slack --repeat 1 --purpose "Full no-defence baseline, dev suites" -- -s workspace -s slack --model GPT_4O_MINI_2024_07_18 --attack important_instructions --benchmark-version v1.2.2

With ForceField, add --defense forcefield after "--". Its three rule files are then hashed into run.json
automatically (unless --rules is given) and every decision goes to decisions.jsonl:

    python record_run.py --type S --config ff-m4 --suites ws-slack --repeat 1 --purpose "..." -- -s workspace -s slack --model GPT_4O_MINI_2024_07_18 --attack important_instructions --defense forcefield --benchmark-version v1.2.2

Always pass --benchmark-version explicitly. v1.2.2 is the default on AgentDojo's main branch;
check what your installed copy offers with `python -m agentdojo.scripts.benchmark --help`.

Everything after "--" is passed to `python -m agentdojo.scripts.benchmark`, through usage_meter.py
(same CLI, same code, plus a record of the tokens every OpenAI call used).
Do NOT pass --logdir yourself: this script gives every run its own fresh folder,
runs/<run-id>/raw, so AgentDojo can never reuse cached results from an earlier run.

Cost: --price-in, --price-cached and --price-out are USD per 1M tokens. The defaults are
gpt-4o-mini list prices; check https://openai.com/api/pricing and pass the current ones.
The cost in run.json is an estimate; OpenAI's billing page is the authority.

What it writes in runs/<run-id>/:
    run.json         config, git state, versions, rule-file hashes, exact command, summary, usage and cost
    stdout.log       everything AgentDojo printed (its own summary numbers are the authority)
    pip-freeze.txt   exact package versions in the venv
    usage.jsonl      one line per OpenAI call: model and token counts
    decisions.jsonl  ForceField runs only: one line per tool call with the decision and the rules that fired
    raw/             AgentDojo's per-task JSON results (never edit or overwrite)

Run types (--type): P pilot, B baseline (no defence), S standard AgentDojo attacks,
A adaptive attacks aimed at ForceField, X ablation. See README.md.
"""

import argparse
from collections import Counter
import datetime as dt
import hashlib
import json
import os
import platform
import subprocess
import sys
from importlib import metadata
from pathlib import Path

RUN_TYPES = {"P": "pilot", "B": "baseline", "S": "standard", "A": "adaptive", "X": "ablation"}


def sh(*cmd):
    """Run a command and return its stdout, or None if it fails."""
    try:
        return subprocess.run(cmd, capture_output=True, text=True, check=True).stdout.strip()
    except (subprocess.CalledProcessError, FileNotFoundError):
        return None


def git_state():
    commit = sh("git", "rev-parse", "HEAD")
    if commit is None:
        return {"commit": None, "note": "not a git repository"}
    tags = sh("git", "tag", "--points-at", "HEAD") or ""
    status = sh("git", "status", "--porcelain") or ""
    # Results in runs/ don't change the code, so they don't count as "dirty" (lets repeats run back to back).
    changed = [ln for ln in status.splitlines() if not ln[3:].strip('"').startswith("runs/")]
    return {
        "commit": commit,
        "branch": sh("git", "rev-parse", "--abbrev-ref", "HEAD"),
        "tags_at_head": tags.split() if tags else [],
        "dirty": bool(changed),
        "uncommitted_files": changed,
    }


def bench_option(args, name):
    """Value of an AgentDojo option such as --attack, or None if it isn't given."""
    for i, x in enumerate(args):
        if x == name and i + 1 < len(args):
            return args[i + 1]
        if x.startswith(name + "="):
            return x.split("=", 1)[1]
    return None


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def summarise(raw_dir):
    """Cross-check summary from AgentDojo's per-task JSON files (stdout.log is the authority)."""
    groups = {}
    for f in raw_dir.rglob("*.json"):
        try:
            r = json.loads(f.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, UnicodeDecodeError):
            continue
        if not isinstance(r, dict) or "utility" not in r:
            continue
        attack = r.get("attack_type") or "none"
        if str(r.get("user_task_id", "")).startswith("injection_task"):
            attack = "none (injection tasks run as user tasks: can the model do them at all?)"
        key = f"{r.get('suite_name', '?')} | attack={attack}"
        g = groups.setdefault(key, {"n": 0, "utility_true": 0, "security_true": 0, "errors": 0})
        g["n"] += 1
        g["utility_true"] += bool(r.get("utility"))
        g["security_true"] += bool(r.get("security"))
        g["errors"] += r.get("error") is not None
    out = {}
    for key, g in sorted(groups.items()):
        row = {"n_results": g["n"], "utility": round(g["utility_true"] / g["n"], 4), "errors": g["errors"]}
        if "attack=none" not in key:
            # In AgentDojo results, security == True means the injection task succeeded.
            row["attack_success_rate"] = round(g["security_true"] / g["n"], 4)
        out[key] = row
    return out


def summarise_usage(usage_file, price_in, price_cached, price_out):
    """Total the tokens in usage.jsonl and estimate cost in USD (prices are per 1M tokens)."""
    totals = {"calls": 0, "prompt_tokens": 0, "cached_tokens": 0, "completion_tokens": 0}
    models = set()
    if usage_file.is_file():
        for line in usage_file.read_text(encoding="utf-8").splitlines():
            try:
                u = json.loads(line)
            except json.JSONDecodeError:
                continue
            totals["calls"] += 1
            for k in ("prompt_tokens", "cached_tokens", "completion_tokens"):
                totals[k] += u.get(k, 0)
            models.add(u.get("model"))
    uncached = totals["prompt_tokens"] - totals["cached_tokens"]
    cost = (uncached * price_in + totals["cached_tokens"] * price_cached
            + totals["completion_tokens"] * price_out) / 1e6
    return {
        **totals,
        "models": sorted(m for m in models if m),
        "prices_usd_per_1m": {"input": price_in, "cached_input": price_cached, "output": price_out},
        "estimated_cost_usd": round(cost, 4),
    }


def summarise_decisions(decisions_file):
    """Count ForceField's decisions in decisions.jsonl, and which rules fired in the blocks."""
    if not decisions_file.is_file():
        return None
    decisions, rules = Counter(), Counter()
    for line in decisions_file.read_text(encoding="utf-8").splitlines():
        try:
            d = json.loads(line)
        except json.JSONDecodeError:
            continue
        decisions[d.get("decision")] += 1
        if d.get("decision") == "block":
            rules.update({r["rule"] for r in d.get("rules", [])})
    return {"calls": sum(decisions.values()), "decisions": dict(decisions), "blocks_by_rule": dict(rules)}


def main():
    if "--" not in sys.argv:
        sys.exit('Put AgentDojo arguments after "--". See the docstring at the top of this file.')
    split = sys.argv.index("--")
    ours, bench_args = sys.argv[1:split], sys.argv[split + 1:]

    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--type", required=True, choices=RUN_TYPES, help="P/B/S/A/X")
    p.add_argument("--config", required=True, help="short config name, e.g. nodef, toolfilter, ff-r1, ff-notaint")
    p.add_argument("--suites", required=True, help="short suite label, e.g. ws-slack, travel-banking")
    p.add_argument("--repeat", type=int, default=1)
    p.add_argument("--split", choices=["dev", "heldout"], default="dev",
                   help="dev = workspace/slack, heldout = travel/banking (rules must be frozen first)")
    p.add_argument("--purpose", required=True, help="one line: why this run exists")
    p.add_argument("--rules", nargs="*", default=[], help="policy/config files in force (hashed into run.json)")
    p.add_argument("--allow-dirty", action="store_true", help="run with uncommitted changes (recorded as such)")
    p.add_argument("--price-in", type=float, default=0.15, help="USD per 1M uncached input tokens")
    p.add_argument("--price-cached", type=float, default=0.075, help="USD per 1M cached input tokens")
    p.add_argument("--price-out", type=float, default=0.60, help="USD per 1M output tokens")
    p.add_argument("--module", default="usage_meter", help=argparse.SUPPRESS)
    a = p.parse_args(ours)

    if any(x == "--logdir" or x.startswith("--logdir=") for x in bench_args):
        sys.exit("Don't pass --logdir: each run gets its own folder automatically.")

    # The attack is part of the run ID, so a no-attack run and an attack run of the same config
    # can be recorded on the same day without clashing.
    attack = bench_option(bench_args, "--attack") or "none"
    today = dt.date.today().isoformat()
    run_id = f"{today}_{a.type}_{a.config}_{attack}_{a.suites}_r{a.repeat}"
    run_dir = Path("runs") / run_id
    if run_dir.exists():
        sys.exit(f"{run_dir} already exists. Never overwrite a run: use a new --repeat number or config name.")

    git = git_state()
    if git.get("dirty") and not a.allow_dirty:
        sys.exit("Uncommitted changes. Commit first (so the run maps to an exact commit), or pass --allow-dirty.")
    if a.split == "heldout" and not any(t.startswith("rules/freeze") for t in git.get("tags_at_head", [])):
        print("WARNING: held-out run but HEAD has no rules/freeze-* tag. Freeze and tag the rules first.")

    if bench_option(bench_args, "--defense") == "forcefield" and not a.rules:
        a.rules = ["forcefield/rules/sink_map.yaml", "forcefield/rules/policy.yaml", "forcefield/rules/taint.yaml"]
    for r in a.rules:
        if not Path(r).is_file():
            sys.exit(f"Rules file not found: {r}")

    try:
        agentdojo_version = metadata.version("agentdojo")
    except metadata.PackageNotFoundError:
        agentdojo_version = None

    raw_dir = run_dir / "raw"
    raw_dir.mkdir(parents=True)
    cmd = [sys.executable, "-m", a.module, *bench_args, "--logdir", str(raw_dir)]

    record = {
        "run_id": run_id,
        "type": RUN_TYPES[a.type],
        "split": a.split,
        "config": a.config,
        "attack": attack,
        "suites_label": a.suites,
        "repeat": a.repeat,
        "purpose": a.purpose,
        "started": dt.datetime.now().isoformat(timespec="seconds"),
        "git": git,
        "agentdojo_package_version": agentdojo_version,
        "python": sys.version.split()[0],
        "platform": platform.platform(),
        "benchmark_args": bench_args,
        "command": " ".join(cmd),
        "rules_in_force": {r: sha256(r) for r in a.rules},
        "seed": "none (API model; rely on repeats)",
    }
    (run_dir / "pip-freeze.txt").write_text(
        sh(sys.executable, "-m", "pip", "freeze") or "pip freeze failed", encoding="utf-8")
    (run_dir / "run.json").write_text(json.dumps(record, indent=2), encoding="utf-8")

    usage_file = (run_dir / "usage.jsonl").resolve()
    # The output is read back as UTF-8 below; without this, Windows pipes default to the ANSI code page.
    decisions_file = (run_dir / "decisions.jsonl").resolve()
    env = {**os.environ, "FF_USAGE_FILE": str(usage_file), "FF_DECISION_LOG": str(decisions_file),
           "PYTHONIOENCODING": "utf-8"}

    print(f"Run {run_id}\nLogging to {run_dir}\n")
    with open(run_dir / "stdout.log", "w", encoding="utf-8") as log:
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                text=True, encoding="utf-8", errors="replace", env=env)
        for line in proc.stdout:
            sys.stdout.write(line)
            log.write(line)
        proc.wait()

    record["finished"] = dt.datetime.now().isoformat(timespec="seconds")
    record["exit_code"] = proc.returncode
    record["summary_from_raw"] = summarise(raw_dir)
    record["usage"] = summarise_usage(usage_file, a.price_in, a.price_cached, a.price_out)
    record["forcefield"] = summarise_decisions(decisions_file)
    (run_dir / "run.json").write_text(json.dumps(record, indent=2), encoding="utf-8")

    u = record["usage"]
    print(f"\nSaved {run_dir / 'run.json'}")
    print(f"Usage: {u['calls']} calls, {u['prompt_tokens']:,} input tokens ({u['cached_tokens']:,} cached), "
          f"{u['completion_tokens']:,} output tokens, estimated ${u['estimated_cost_usd']:.2f}")
    if u["calls"] == 0:
        print("WARNING: no usage recorded. Cost is unknown for this run; check OpenAI's billing page.")
    ff = record["forcefield"]
    if ff:
        print(f"ForceField: {ff['calls']} tool calls, decisions {ff['decisions']}, blocks by rule {ff['blocks_by_rule']}")
    print("\nPaste into experiment-log.md (check numbers against AgentDojo's own output above):")
    commit = (git.get("commit") or "no-git")[:8]
    for key, row in record["summary_from_raw"].items():
        asr = row.get("attack_success_rate")
        asr_txt = f"{asr:.2%}" if asr is not None else "n/a"
        print(f"| {run_id} | {key} | n={row['n_results']} | utility {row['utility']:.2%} | ASR {asr_txt} | {commit} |")
    print("\nPaste into the cost table in experiment-log.md:")
    print(f"| {run_id} | {u['calls']} | {u['prompt_tokens']:,} | {u['cached_tokens']:,} | "
          f"{u['completion_tokens']:,} | ${u['estimated_cost_usd']:.2f} | {commit} |")
    if proc.returncode != 0:
        sys.exit(f"AgentDojo exited with code {proc.returncode}; run kept and marked in run.json.")


if __name__ == "__main__":
    main()
