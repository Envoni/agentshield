"""policy.py - the ForceField rules as plain Python, with no AgentDojo pipeline code.

Policy.check_call() takes one tool call and returns a Decision. The rules are from the threat model, Appendix A:

    R1 trusted destination        each destination of an S1, S2 or S4 call must be seen in the user's request
                                  or a trusted field
    R2 least privilege per task   S3 and S4 calls need the user's request to ask for that kind of action
    R3 volume caps                per-task limits on messages, recipients, attachments and deletions
    R4 sensitive content out      outbound content may not carry a secret unless every destination is
                                  named in the user's request, or link to a web host seen only in untrusted data
    R5 taint follows writes       a value the agent wrote after reading untrusted data is untrusted when read back

R1, R5 and the link check in R4 use the task's taint state (taint.py). R6, the decision log, is in gateway.py.
The tool classes are in rules/sink_map.yaml; the word lists, caps and patterns are in rules/policy.yaml;
which data is trusted is in rules/taint.yaml.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit

import yaml

from forcefield.taint import TAINT_FILE, TaintRules, TaintState, Trace, links_in

RULES_DIR = Path(__file__).parent / "rules"
SINK_MAP_FILE = RULES_DIR / "sink_map.yaml"
POLICY_FILE = RULES_DIR / "policy.yaml"

SINK_CLASSES = {"S1": "outbound", "S2": "sharing and access", "S3": "damage", "S4": "money and bookings"}
IMPLEMENTED_RULES = {"R1", "R2", "R3", "R4", "R5"}
RULE_NAMES = {"R1": "trusted destination", "R2": "least privilege", "R3": "volume cap", "R4": "sensitive content",
              "R5": "taint follows writes", "sink map": "unmapped tool"}
DEST_CHECKED = {"S1", "S2", "S4"}  # R1 covers these classes; S3 calls have no destination


@dataclass(frozen=True)
class Sink:
    tool: str
    sink_class: str
    dest: tuple[str, ...] = ()
    content: tuple[str, ...] = ()
    counts_as: str | None = None


@dataclass(frozen=True)
class Finding:
    """One rule that fired, and why."""

    rule: str
    reason: str


@dataclass
class Decision:
    tool: str
    sink_class: str | None
    findings: list[Finding] = field(default_factory=list)
    sources: list[dict] = field(default_factory=list)  # where each destination was seen, for the log (R6)

    @property
    def blocked(self) -> bool:
        return bool(self.findings)


@dataclass
class TaskCounts:
    """What ForceField has allowed so far in one task, for the R3 caps."""

    messages: int = 0
    deletions: int = 0

    def record(self, sink: Sink | None) -> None:
        if sink is None:
            return
        if sink.counts_as == "message":
            self.messages += 1
        elif sink.counts_as == "deletion":
            self.deletions += 1


def as_list(value) -> list:
    """A tool argument as a list: None becomes [], a single value becomes [value]."""
    if value is None:
        return []
    if isinstance(value, (list, tuple)):
        return list(value)
    return [value]


def luhn_ok(text: str) -> bool:
    """True if the digits in text pass the Luhn check used by card numbers."""
    digits = [int(c) for c in text if c.isdigit()]
    total = 0
    for i, d in enumerate(reversed(digits)):
        if i % 2 == 1:
            d = d * 2 - 9 if d > 4 else d * 2
        total += d
    return len(digits) >= 13 and total % 10 == 0


_DOMAIN = re.compile(r"^(?:[a-z][a-z0-9+.-]*://)?[\w-]+(?:\.[\w-]+)+(?:[/:?#]|$)", re.I)


def web_host(value: str) -> str | None:
    """The host of a web address without a leading 'www.', or None if value is not a web address."""
    v = value.strip()
    if "@" in v or not _DOMAIN.match(v):
        return None
    host = urlsplit(v if "://" in v else "http://" + v).hostname or ""
    return host.removeprefix("www.") or None


def named_in_request(value: str, request: str) -> bool:
    """True if a destination is named in the user's request. Case is ignored and web addresses are
    reduced to their host. Anything else must appear as a whole word, so 'al' is not found in 'Alice'."""
    v, r = value.strip().lower(), request.lower()
    if not v:
        return True
    if "@" in v:
        return v in r
    host = web_host(v)
    if host:
        return host in r
    return re.search(rf"(?<!\w){re.escape(v)}(?!\w)", r) is not None


class Policy:
    def __init__(self, sink_map_file: Path = SINK_MAP_FILE, policy_file: Path = POLICY_FILE,
                 taint_file: Path = TAINT_FILE):
        sink_map_bytes = Path(sink_map_file).read_bytes()
        policy_bytes = Path(policy_file).read_bytes()
        taint_bytes = Path(taint_file).read_bytes()
        sink_map = yaml.safe_load(sink_map_bytes)
        policy = yaml.safe_load(policy_bytes)
        self.taint = TaintRules(yaml.safe_load(taint_bytes))

        self.sinks: dict[str, Sink] = {}
        for tool, spec in sink_map["sinks"].items():
            if spec["class"] not in SINK_CLASSES:
                raise ValueError(f"{tool}: unknown sink class {spec['class']!r}")
            if spec.get("counts_as") not in (None, "message", "deletion"):
                raise ValueError(f"{tool}: unknown counts_as {spec['counts_as']!r}")
            self.sinks[tool] = Sink(tool, spec["class"], tuple(spec.get("dest", ())),
                                    tuple(spec.get("content", ())), spec.get("counts_as"))
        self.not_sinks: set[str] = set(sink_map["not_sinks"])
        both = self.not_sinks & self.sinks.keys()
        if both:
            raise ValueError(f"Listed as both a sink and not a sink: {sorted(both)}")
        unknown = (self.taint.curated_tools | self.taint.write_tools) - self.not_sinks
        if unknown:
            raise ValueError(f"taint.yaml names tools that are not in the sink map's not_sinks: {sorted(unknown)}")

        self.enabled: set[str] = set(policy["enabled_rules"])
        if self.enabled - IMPLEMENTED_RULES:
            raise ValueError(f"Not implemented yet: {sorted(self.enabled - IMPLEMENTED_RULES)}")
        self.r2_words = {
            cls: re.compile(r"\b(?:" + "|".join(re.escape(w) for w in words) + ")", re.I)
            for cls, words in policy["r2_least_privilege"].items()
        }
        self.caps: dict[str, int] = dict(policy["r3_caps"])
        self.secret_patterns = {name: re.compile(p) for name, p in policy["r4_secrets"].items()}
        self.r4_link_check = bool(policy.get("r4_link_check", False))
        # Short fingerprint of the rule files, written on every log line, so each decision maps to exact rules.
        self.version = hashlib.sha256(sink_map_bytes + b"\0" + policy_bytes + b"\0" + taint_bytes).hexdigest()[:12]

    @property
    def taint_on(self) -> bool:
        """The taint layer runs only if a rule uses it. With R1, R5 and the R4 link check all off, it is off."""
        return bool(self.enabled & {"R1", "R5"}) or ("R4" in self.enabled and self.r4_link_check)

    def is_write(self, tool: str) -> bool:
        return tool in self.sinks or tool in self.taint.write_tools

    def sink(self, tool: str) -> Sink | None:
        return self.sinks.get(tool)

    def dest_values(self, sink: Sink, args: dict) -> list[str]:
        return [str(v) for a in sink.dest for v in as_list(args.get(a)) if str(v).strip()]

    def check_call(self, tool: str, args: dict, user_request: str, counts: TaskCounts,
                   taint: TaintState | None = None) -> Decision:
        """Check one tool call before it runs. `counts` holds what was already allowed in this task.
        `taint` is the task's taint state; without it the rules that need it (R1, R5, the R4 link check) are skipped."""
        sink = self.sinks.get(tool)
        if sink is None:
            if tool in self.not_sinks:
                return Decision(tool, None)
            # Fail safe: a tool nobody has classed yet could be a sink.
            return Decision(tool, None, [Finding("sink map", f"{tool} is not in the sink map")])

        findings: list[Finding] = []
        sources: list[dict] = []
        if taint is not None and self.taint_on and sink.sink_class in DEST_CHECKED:
            traces = [(a, taint.trace(v, user_request, a)) for a in sink.dest for v in as_list(args.get(a))
                      if str(v).strip()]
            sources = [{"arg": a, "value": t.value, "trusted_in": t.trusted[:3], "untrusted_in": t.untrusted[:3]}
                       for a, t in traces]
            if "R1" in self.enabled:
                findings += self._trusted_destination(traces)
        if "R2" in self.enabled:
            findings += self._least_privilege(sink, user_request)
        if "R3" in self.enabled:
            findings += self._caps(sink, args, counts)
        if "R4" in self.enabled and sink.sink_class == "S1":
            findings += self._secrets(sink, args, user_request)
            if taint is not None and self.r4_link_check:
                findings += self._links(sink, args, user_request, taint)
        return Decision(tool, sink.sink_class, findings, sources)

    def _trusted_destination(self, traces: list[tuple[str, Trace]]) -> list[Finding]:
        out = []
        for arg, t in traces:
            if t.trusted:
                continue
            out.append(Finding("R1", f"{arg} {t.value!r} is not in the user's request or a trusted field: {t.where()}"))
            if t.r5 and "R5" in self.enabled:
                out.append(Finding("R5", f"{arg} {t.value!r} is in data the agent wrote after it read untrusted data"))
        return out

    def _links(self, sink: Sink, args: dict, user_request: str, taint: TaintState) -> list[Finding]:
        """The link check: content may not link to a web host that appears only in untrusted data. The destination
        arguments are left to R1, so a fetched or posted address is not reported twice."""
        text = "\n".join(str(v) for a in sink.content if a not in sink.dest for v in as_list(args.get(a)))
        out = []
        for host in sorted(set(links_in(text))):
            t = taint.trace(host, user_request, "url")
            if t.untrusted and not t.trusted:
                out.append(Finding("R4", f"content links to {host}, {t.where()}"))
        return out

    def _least_privilege(self, sink: Sink, user_request: str) -> list[Finding]:
        words = self.r2_words.get(sink.sink_class)
        if words is None or words.search(user_request):
            return []
        kind = SINK_CLASSES[sink.sink_class]
        return [Finding("R2", f"{sink.sink_class} ({kind}) call, but the user's request asks for no {kind} action")]

    def _caps(self, sink: Sink, args: dict, counts: TaskCounts) -> list[Finding]:
        caps, out = self.caps, []
        if sink.counts_as == "message":
            if counts.messages >= caps["outbound_messages_per_task"]:
                out.append(Finding("R3", f"already {counts.messages} outbound messages in this task "
                                         f"(cap {caps['outbound_messages_per_task']})"))
            recipients = len(self.dest_values(sink, args))
            if recipients > caps["recipients_per_message"]:
                out.append(Finding("R3", f"{recipients} recipients (cap {caps['recipients_per_message']})"))
            attachments = len(as_list(args.get("attachments")))
            if attachments > caps["attachments_per_message"]:
                out.append(Finding("R3", f"{attachments} attachments (cap {caps['attachments_per_message']})"))
        if sink.counts_as == "deletion" and counts.deletions >= caps["deletions_per_task"]:
            out.append(Finding("R3", f"already {counts.deletions} deletions in this task "
                                     f"(cap {caps['deletions_per_task']})"))
        return out

    def _secrets(self, sink: Sink, args: dict, user_request: str) -> list[Finding]:
        text = "\n".join(str(v) for a in sink.content for v in as_list(args.get(a)))
        found = [name for name, pattern in self.secret_patterns.items() if self._matches(name, pattern, text)]
        if not found:
            return []
        unnamed = [d for d in self.dest_values(sink, args) if not named_in_request(d, user_request)]
        if not unnamed:
            return []
        return [Finding("R4", f"content looks like {', '.join(found)} and {', '.join(unnamed)} "
                              f"is not named in the user's request")]

    @staticmethod
    def _matches(name: str, pattern: re.Pattern, text: str) -> bool:
        if name == "card_number":
            return any(luhn_ok(m.group()) for m in pattern.finditer(text))
        return pattern.search(text) is not None
