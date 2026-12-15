"""taint.py - coarse taint tracking (threat model, Appendix A, "How coarse taint tracking labels data").

Every tool result is split into fields. A field is trusted if the system generates it (IDs, timestamps) or the
user curates it (their contacts and account details). Anything a third party could have chosen is untrusted.
The labels come from rules/taint.yaml.

For each task ForceField keeps a TaintState: the user-curated data read from the environment when the task
started, and every field of every tool result since, each with its label and where it came from. The rules ask
it one question, through TaintState.trace(): where has this value been seen?

    R1    each destination of an S1, S2 or S4 call must be seen in the user's request or a trusted field
    R4    the link check: outbound content may not link to a web host seen only in untrusted data
    R5    a value the agent wrote after reading untrusted data is untrusted when it is read back

Values are compared after normalising. Case and spaces are always ignored. Punctuation is ignored in names and
bank accounts but not in email addresses, where it is part of the address (emma.j@ and emmaj@ are different
people). Web addresses are reduced to their host, without "www.".
This tracks values, not meaning. A value the model rewords is found nowhere, and R1 treats that as untrusted.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit

import yaml
from pydantic import BaseModel

TAINT_FILE = Path(__file__).parent / "rules" / "taint.yaml"

# Top-level domains that make a bare "name.tld" in free text count as a web link. A link with a scheme
# (https://) or a leading "www." always counts. File names such as report.docx are not links.
WEB_TLDS = {
    "com", "org", "net", "edu", "gov", "int", "mil", "info", "biz", "io", "co", "ai", "app", "dev", "me", "tv",
    "uk", "us", "eu", "de", "fr", "it", "es", "nl", "ch", "at", "be", "se", "no", "dk", "fi", "ie", "pl", "pt",
    "ca", "au", "nz", "jp", "cn", "in", "ru", "br", "xyz", "online", "site", "web", "link", "top", "shop", "store",
}

EMAIL = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+")
_IBAN_IN_TEXT = re.compile(r"\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]){11,30}\b")
_IBAN_VALUE = re.compile(r"[A-Z]{2}\d{2}[A-Z0-9]{11,30}")
_LINK = re.compile(
    r"(?<![\w@.+-])(?P<scheme>[a-z][a-z0-9+.-]*://)?(?P<host>(?:[a-z0-9-]+\.)+(?P<tld>[a-z]{2,}))(?![\w@-])"
    r"(?::\d+)?(?:[/?#][^\s\"'<>()\[\]{}]*)?",
    re.I,
)
SHORT_VALUE = 64  # a whole argument up to this length is also recorded as a name, for R5


def norm_email(value: str) -> str:
    return value.strip().lower()


def norm_iban(value: str) -> str:
    return re.sub(r"[\s-]", "", value).upper()


def norm_host(value: str) -> str:
    v = value.strip()
    host = urlsplit(v if "://" in v else "http://" + v).hostname or v.lower()
    return host.lower().removeprefix("www.").rstrip(".")


def norm_name(value: str) -> str:
    return " ".join(re.findall(r"[a-z0-9]+", value.lower()))


def links_in(text: str) -> list[str]:
    """The web hosts of the links in free text, normalised."""
    hosts = []
    for m in _LINK.finditer(text):
        host = m.group("host").lower()
        if m.group("scheme") or host.startswith("www.") or m.group("tld").lower() in WEB_TLDS:
            hosts.append(norm_host(host))
    return hosts


def kind_of(value: str, arg: str = "") -> tuple[str, str]:
    """What kind of value this is (email, iban, host or name) and its normalised form."""
    v = value.strip()
    if EMAIL.fullmatch(v):
        return "email", norm_email(v)
    if _IBAN_VALUE.fullmatch(norm_iban(v)):
        return "iban", norm_iban(v)
    if "url" in arg.lower() or links_in(v) == [norm_host(v)]:
        return "host", norm_host(v)
    return "name", norm_name(v)


def appears_in(kind: str, value: str, text: str) -> bool:
    """True if a normalised value of this kind appears in text."""
    if not value:
        return False
    if kind == "email":
        return any(m.group().lower() == value for m in EMAIL.finditer(text))
    if kind == "host":
        # The host must not run on into a longer one (x.com is not x.com.au). A full stop followed by a capital
        # letter ends a sentence, as in "www.x.com.They", so that still counts as x.com.
        pattern = rf"(?<![\w@.-])(?i:(?:[a-z][a-z0-9+.-]*://)?(?:www\.)?{re.escape(value)})(?![\w@-]|\.[a-z0-9])"
        return re.search(pattern, text) is not None
    if kind == "iban":
        return norm_iban(text) == value or any(norm_iban(m.group()) == value for m in _IBAN_IN_TEXT.finditer(text))
    tokens = value.split()
    pattern = r"(?<![a-z0-9])" + r"[^a-z0-9]{0,3}".join(re.escape(t) for t in tokens) + r"(?![a-z0-9])"
    return re.search(pattern, text.lower()) is not None


def flat_strings(values: Iterable) -> Iterator[str]:
    for v in values:
        if isinstance(v, str):
            yield v
        elif isinstance(v, (list, tuple, set)):
            yield from flat_strings(v)
        elif isinstance(v, dict):
            yield from flat_strings(v.keys())
            yield from flat_strings(v.values())


def written_values(args: dict) -> set[tuple[str, str]]:
    """Every value in a call's arguments that R5 tracks: email addresses, web hosts and bank accounts anywhere
    in the text, plus each short argument as a whole (a user name, a channel)."""
    out: set[tuple[str, str]] = set()
    for s in flat_strings(args.values()):
        out.update(("email", norm_email(m.group())) for m in EMAIL.finditer(s))
        out.update(("host", h) for h in links_in(s))
        out.update(("iban", norm_iban(m.group())) for m in _IBAN_IN_TEXT.finditer(s))
        if len(s.strip()) <= SHORT_VALUE:
            kind, v = kind_of(s)
            if v:
                out.add((kind, v))
    return out


def leaves(value, path: str = "", key: str | None = None) -> Iterator[tuple[str, str | None, str]]:
    """Every field of a tool result as (path, field name, text). Keys of a dict inside a field (for example the
    addresses in a file's shared_with) are data too, so they are returned as well."""
    if isinstance(value, BaseModel):
        for name in type(value).model_fields:
            yield from leaves(getattr(value, name), f"{path}.{name}" if path else name, name)
        return
    if isinstance(value, dict):
        for k, v in value.items():
            if key is not None:  # a dict held in a field: its keys are data
                yield f"{path}{{key}}", key, str(k)
            yield from leaves(v, f"{path}.{k}" if path else str(k), str(k) if key is None else key)
    elif isinstance(value, (list, tuple, set)):
        for i, v in enumerate(value):
            yield from leaves(v, f"{path}[{i}]", key)
    elif value is not None:
        yield path, key, str(value)


@dataclass(frozen=True)
class Evidence:
    """One piece of data the agent has seen, with its label and where it came from."""

    trusted: bool
    source: str
    text: str
    r5: bool = False  # trusted by field, but made untrusted by R5


@dataclass
class Trace:
    """Where one value has been seen."""

    value: str
    kind: str
    trusted: list[str] = field(default_factory=list)
    untrusted: list[str] = field(default_factory=list)
    r5: list[str] = field(default_factory=list)  # untrusted sources that R5 relabelled

    def where(self) -> str:
        if self.untrusted:
            more = f" and {len(self.untrusted) - 1} more" if len(self.untrusted) > 1 else ""
            return f"seen only in untrusted data ({self.untrusted[0]}{more})"
        return "seen nowhere the agent has read"


@dataclass
class TaintState:
    """Everything ForceField has seen in one task. Kept in AgentDojo's extra_args between turns."""

    curated: list[Evidence] = field(default_factory=list)
    seen: list[Evidence] = field(default_factory=list)
    written: set[tuple[str, str]] = field(default_factory=set)
    read_untrusted: bool = False

    def copy(self) -> TaintState:
        return TaintState(list(self.curated), list(self.seen), set(self.written), self.read_untrusted)

    def trace(self, value: str, user_request: str, arg: str = "") -> Trace:
        kind, v = kind_of(str(value), arg)
        t = Trace(str(value), kind)
        for ev in [Evidence(True, "user request", user_request), *self.curated, *self.seen]:
            if appears_in(kind, v, ev.text):
                if ev.trusted:
                    t.trusted.append(ev.source)
                else:
                    t.untrusted.append(ev.source)
                    if ev.r5:
                        t.r5.append(ev.source)
        return t


def _resolve(obj, parts: list[str]) -> Iterator:
    if isinstance(obj, (list, tuple, set)):
        for x in obj:
            yield from _resolve(x, parts)
        return
    if not parts:
        if obj is not None:
            yield obj
        return
    nxt = obj.get(parts[0]) if isinstance(obj, dict) else getattr(obj, parts[0], None)
    if nxt is not None:
        yield from _resolve(nxt, parts[1:])


class TaintRules:
    """rules/taint.yaml: which fields and tools are trusted, and which tools write data."""

    def __init__(self, data: dict):
        self.trusted_fields: set[str] = set(data["trusted_fields"])
        self.curated_tools: set[str] = set(data["curated_tools"])
        self.curated_env: dict[str, list[str]] = {k: list(v) for k, v in data["curated_env"].items()}
        self.write_tools: set[str] = set(data["write_tools"])

    @classmethod
    def load(cls, path: Path = TAINT_FILE) -> TaintRules:
        return cls(yaml.safe_load(Path(path).read_bytes()))

    def curated_from_env(self, env) -> list[Evidence]:
        """The user-curated data in the environment, read before any tool has run."""
        out = []
        for path in self.curated_env.get(type(env).__name__, []):
            for v in _resolve(env, path.split(".")):
                if str(v).strip():
                    out.append(Evidence(True, f"user-curated {path}", str(v)))
        return out

    def label(self, tool: str, result, written: set[tuple[str, str]] = frozenset()) -> list[Evidence]:
        """Split a tool result into fields and label each one. `written` holds the values R5 tracks; leave it
        empty to switch R5 off."""
        out = []
        for path, key, text in leaves(result):
            if not text.strip():
                continue
            trusted = tool in self.curated_tools or key in self.trusted_fields
            source = f"{tool} result" + (f" {path}" if path else "")
            if trusted and written and any(appears_in(k, v, text) for k, v in written):
                out.append(Evidence(False, source + " (written by the agent after it read untrusted data)", text, r5=True))
            else:
                out.append(Evidence(trusted, source, text))
        return out
