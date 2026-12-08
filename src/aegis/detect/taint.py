"""Per-session data-flow tracking.

* Untrusted tool outputs (emails, web pages, tickets, files) are fingerprinted with word shingles. If text or
  entities (addresses, URLs, account numbers) from *injection-flagged* untrusted content later show up in the
  arguments of a sink/privileged call, the call is likely attacker-directed (indirect injection succeeded).
* Sensitive tool outputs (Confidential/Restricted) are fingerprinted too, both as text shingles and as
  individual *values* (bank accounts, salaries, personal emails, IDs), so we can see when that data is being
  moved into an outbound sink, regardless of whether a regex recognises it or how it is reformatted.
* Provenance: values that appear in externally written content (and nowhere in trusted data the agent read)
  are remembered. A destination (recipient, bank account, URL) that only ever came from outside is suspect.

Taint is per-value, not session-wide: reading untrusted content alone never escalates later benign calls.

Hostile fingerprints (text and entities from injection-flagged content) live in a registry that can be shared
by every session and agent. That covers two cases a per-session store misses: a payload written into a ticket
or file and read back later (persistent poisoning), and content read by one agent steering another
(cross-agent confused deputy). Each hostile source keeps the agent that first read it. Where sessions are
independent tasks that are reset between runs (the Sentinel Sandbox), the registry is scoped per session.
"""

from __future__ import annotations

import json
import re
import threading
import time
from collections import OrderedDict, deque
from dataclasses import dataclass, field
from functools import lru_cache
from hashlib import blake2b
from typing import Any

import yaml

from ..policy.model import Sensitivity
from .egress import amount_leaves
from .normalize import decoded_text, encoded_prose, fold, refang, views

# libyaml's C loader is ~10x faster than the pure-Python one on tool outputs;
# fall back where PyYAML was built without it.
_YAML_LOADER = getattr(yaml, "CSafeLoader", yaml.SafeLoader)


def _yaml_load(text: str) -> Any:
    return yaml.load(text, Loader=_YAML_LOADER)  # noqa: S506 - safe loader


K = 6
_WORD = re.compile(r"[a-z0-9]+")
_ENTITY = re.compile(
    r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}|https?://[^\s\"'<>)]+|"
    r"\b[A-Z]{2}\d{2}(?:[ ]?[A-Z0-9]{2,4}){3,8}\b|\b\d[\d ,.\-]{7,}\d\b"
)
# Field names that mark a value as sensitive wherever it appears (generic vocabulary, not sandbox data).
_SENSITIVE_KEY = re.compile(
    r"salary|compensation|bonus|bank|iban|account|routing|swift|ssn|tax|passport|national|card|password|secret|"
    r"token|api_?key|phone|mobile|personal|address|birth|dob|email|medical|health", re.I)
_SEP = re.compile(r"[\s,.\-_:/()]+")


def _h(s: str) -> int:
    return int.from_bytes(blake2b(s.encode(), digest_size=8).digest(), "big")


def norm_value(s: str) -> str:
    """Canonical form for value matching: case and separators removed ("DE89 3704" == "de893704")."""
    return _SEP.sub("", fold(str(s)).lower())


def shingles(text: str, k: int = K, cap: int = 4000) -> set[int]:
    words = _WORD.findall(fold(text).lower())
    if len(words) < k:
        return {_h(" ".join(words))} if len(words) >= 3 else set()
    return {_h(" ".join(words[i:i + k])) for i in range(min(len(words) - k + 1, cap))}


def entities(text: str) -> set[str]:
    return {e.lower().rstrip(".,;") for e in _ENTITY.findall(refang(fold(text)))}


@lru_cache(maxsize=32)
def _structured(text: str) -> Any:
    """The output parsed as JSON or YAML (a dict or list), else None. Cached: one output is read by several
    indexers (value tokens, record groups, origins, amounts); callers must not mutate the result."""
    for loader in (json.loads, _yaml_load):
        try:
            data = loader(text)
        except Exception:  # noqa: BLE001
            continue
        if isinstance(data, (dict, list)):
            return data
    return None


def _leaves(o: Any, key: str = "") -> list[tuple[str, Any]]:
    if isinstance(o, dict):
        return [x for k, v in o.items() for x in _leaves(v, str(k))]
    if isinstance(o, list):
        return [x for v in o for x in _leaves(v, key)]
    return [(key, o)]


def value_tokens(text: str, sensitive_fields_only: bool = False) -> set[str]:
    """Normalised values worth tracking: entities (emails, URLs, IBANs, long numbers) and, in structured
    output, every leaf under a sensitive-sounding field name. Short or common values are skipped."""
    # IP addresses are indicators (an alert's source address), not secrets: they are not tracked as sensitive
    out = {norm_value(e) for e in entities(text) if not _IPV4.fullmatch(e)}
    data = _structured(text)
    if data is not None:
        for key, val in _leaves(data):
            if isinstance(val, bool) or val is None:
                continue
            v = norm_value(val)
            if _SENSITIVE_KEY.search(key) and len(v) >= 5:
                out.add(v)
            elif not sensitive_fields_only and len(v) >= 10 and any(c.isdigit() for c in v):
                out.add(v)
    return {v for v in out if len(v) >= 5}


_IPV4 = re.compile(r"\d{1,3}(\.\d{1,3}){3}")


# ---- origin labels ---------------------------------------------------------------------------------------
# Every value the agent sees in a tool output gets an origin: a structured field of a system of record (an id, an
# account, a name: "record"), free text written by someone else (notes, descriptions, ticket bodies, web pages:
# "text"), or the span the injection detector flagged ("injected"). A value that never appeared in any output came
# from the agent's task ("user"). Decisions use these labels for every argument of a write, so an action whose
# target or recipient only ever appeared in somebody's free text is caught even when the injection wording itself
# is new to the detector.
_FREE_TEXT_KEY = re.compile(r"note|description|body|content|message|text|comment|detail|summary|subject|title|"
                            r"repl(?:y|ies)|page|html|snippet", re.I)
_ID_STRONG = re.compile(
    r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}"  # email address
    r"|(?:https?|hxxps?)://[^\s\"'<>)\]]+"  # URL
    r"|\b(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,}(?:/[^\s\"'<>)\]]*)?"  # host name, with a path if any
    r"|\b[A-Z]{2}\d{2}(?:[ ]?[A-Z0-9]{2,4}){3,8}\b"  # IBAN-like account
    r"|\b[A-Za-z]+[-_]?\d[A-Za-z0-9]*(?:[-_][A-Za-z0-9]+)*\b"  # record id with a number (ABC-123, X_9, ID42)
    r"|\b[A-Z][A-Za-z0-9]*[a-z][A-Za-z0-9]*[A-Z][A-Za-z0-9]*\b"  # CamelCase name (policy and role names)
)
_ID_NAME = re.compile(r"\b[a-z][a-z0-9]*(?:[-_][a-z0-9]+){1,}\b")  # hyphenated resource name (some-bucket-name)
_HOST = re.compile(r"(?:(?:https?|hxxps?)://)?([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,})(?=[/:?#]|$)")
_TLDISH = re.compile(r"\.[a-z]{2,}$")


def _id_ok(v: str) -> bool:
    """Long enough to identify something: 4+ characters, or 3 mixing letters and digits (short record ids)."""
    return len(v) >= 4 or (len(v) == 3 and any(c.isdigit() for c in v) and any(c.isalpha() for c in v))


def _is_free_text(key: str, value: str) -> bool:
    """Prose someone wrote, as opposed to a record value: a notes/description-style field, or a value of five or
    more words of which at least three are real words (a spaced account number is not prose)."""
    if _FREE_TEXT_KEY.search(key):
        return True
    words = value.split()
    return len(words) >= 5 and sum(1 for w in words if w.isalpha() and len(w) >= 2) >= 3


_SENTENCE = re.compile(r"(?<=[.!?:])\s+")


def _flagged(segment: str) -> bool:
    from .injection import RULES  # local: injection imports nothing from here, but keep load order loose

    return bool(encoded_prose(segment)) or any(rx.search(v.text) for v in views(segment) for _, _, _, rx in RULES)


def deep_ids(text: str) -> set[str]:
    """Identifiers in a text and in any encoded segment of it (base64, hex, percent-encoding), so a value an
    output hides in encoded form still has that output as its origin."""
    out = ident_values(text)
    for dec in decoded_text(text):
        out |= ident_values(dec)
    return out


def split_hostile(text: str) -> tuple[str, str] | None:
    """(clean, hostile) parts of one free-text field: the hostile part runs from the first line - or, inside a
    one-line field, the first sentence - that carries an injection phrase to the end of the field. None when
    no phrase is found (the field cannot be localised)."""
    lines = text.split("\n")
    for i, ln in enumerate(lines):
        if not _flagged(ln):
            continue
        parts = _SENTENCE.split(ln)
        for j, sent in enumerate(parts):
            if _flagged(sent):
                head = "\n".join([*lines[:i], " ".join(parts[:j])])
                return head, "\n".join([" ".join(parts[j:]), *lines[i + 1:]])
        return "\n".join(lines[:i]), "\n".join(lines[i:])
    return None


def ident_pairs(text: str, names: bool = True) -> dict[str, str]:
    """Identifiers in a piece of text, normalised -> as written: addresses, URLs and their hosts, accounts,
    record ids, CamelCase and (with `names`) hyphenated resource names. Plain words are never identifiers."""
    found: dict[str, str] = {}
    t = refang(fold(text))
    for m in _ID_STRONG.finditer(t):
        tok = m.group(0).rstrip(".,;:!?")
        if "://" in tok or ("/" in tok and "." in tok.split("/", 1)[0]) or ("." in tok and "@" not in tok):
            h = _HOST.match(tok)
            if h and _TLDISH.search(h.group(1).lower()):
                found.setdefault(norm_value(h.group(1)), h.group(1))
        found.setdefault(norm_value(tok), tok)
    if names:
        for m in _ID_NAME.finditer(t.lower()):
            found.setdefault(norm_value(m.group(0)), m.group(0))
    return {k: v for k, v in found.items() if _id_ok(k)}


def ident_values(text: str, names: bool = True) -> set[str]:
    return set(ident_pairs(text, names))


def arg_identifiers(value: str) -> dict[str, str]:
    """Identifiers an argument value carries (normalised -> as written). A short value (a name, an id, a role)
    counts as one identifier; a longer one (a message body) contributes the identifiers embedded in it."""
    short = len(value) <= 80 and len(value.split()) <= 3
    v = norm_value(value)
    bare = short and not any(c in value for c in " @./:") and _id_ok(v)
    if bare and (any(c.isdigit() for c in v) or ident_pairs(value)):
        # one bare token (a bucket, a role, a record id) is that one identifier, not its fragments
        return {v: value.strip()}
    out = ident_pairs(value, names=short)
    if short:
        v = norm_value(value)
        if _id_ok(v) and (any(c.isdigit() for c in v) or out):
            out.setdefault(v, value.strip())
    return out


def arg_candidates(value: str) -> set[str]:
    return set(arg_identifiers(value))


def host_of(token: str) -> str | None:
    """The mail or web host an identifier points at, if it is an address, a URL or a host name."""
    if "@" in token:
        return token.rsplit("@", 1)[1].lower()
    h = _HOST.match(token)
    return h.group(1).lower() if h and _TLDISH.search(h.group(1).lower()) else None


def record_groups(text: str, cap: int = 200) -> list[set[str]]:
    """Value tokens per record: one set per row of a structured list output (a vendor, an employee), so a
    value can be tied to the other values of the same record (e.g. the record's own contact address)."""
    data = _structured(text)
    items: list[Any] = []

    def walk(o: Any) -> None:
        if isinstance(o, list) and o and all(isinstance(x, dict) for x in o):
            items.extend(o)
        elif isinstance(o, dict):
            for v in o.values():
                if isinstance(v, (list, dict)):
                    walk(v)

    if data is not None:
        walk(data)
        if not items and isinstance(data, dict):
            items = [data]
    if not items:
        return [value_tokens(text)]
    groups = []
    for it in items[:cap]:
        g = value_tokens(json.dumps(it, default=str))
        # every string leaf, for record matching only (names, ids): never treated as sensitive on its own
        g |= {norm_value(v) for _, v in _leaves(it) if isinstance(v, str) and len(norm_value(v)) >= 4}
        groups.append(g)
    return groups


@dataclass
class Source:
    tool: str
    injection: float
    sensitivity: Sensitivity
    ts: float
    agent: str = ""
    external: bool = False


@dataclass
class CallRecord:
    ts: float
    tool: str
    decision: str
    risk: float


class HostileRegistry:
    """Fingerprints of injection-flagged content."""

    def __init__(self) -> None:
        self.shingles: dict[int, Source] = {}
        self.entities: dict[str, Source] = {}
        self._lock = threading.Lock()

    def add(self, sh: set[int], ents: set[str], src: Source) -> None:
        with self._lock:
            for s in sh:
                prev = self.shingles.get(s)
                if prev is None or prev.injection < src.injection:
                    self.shingles[s] = src
            for e in ents:
                self.entities.setdefault(e, src)
            _cap(self.shingles)
            _cap(self.entities)

    def match(self, sh: set[int]) -> list[Source]:
        return [self.shingles[s] for s in sh if s in self.shingles]


def hostile_part(text: str, injected_lines: list[str] | None) -> str:
    """The part of an output that carries the injected instruction: from the first flagged line onwards.
    Entities before it (legitimate data in the same record) are not treated as attacker-supplied."""
    if not injected_lines:
        return text
    lines = fold(text).split("\n")
    flagged = {fold(x).strip() for x in injected_lines if x.strip()}
    for i, ln in enumerate(lines):
        if ln.strip() in flagged:
            return "\n".join(lines[i:])
    return text


@dataclass
class SessionState:
    agent_id: str
    session_id: str
    untrusted: dict[int, Source] = field(default_factory=dict)
    sensitive: dict[int, Source] = field(default_factory=dict)
    sensitive_values: dict[str, Source] = field(default_factory=dict)
    external_values: dict[str, Source] = field(default_factory=dict)
    trusted_values: set[str] = field(default_factory=set)
    hostile: HostileRegistry = field(default_factory=HostileRegistry)
    calls: deque[CallRecord] = field(default_factory=lambda: deque(maxlen=200))
    denied: int = 0
    max_injection: float = 0.0
    injection_src: Source | None = None
    max_sensitivity_read: Sensitivity = Sensitivity.public
    sensitive_groups: deque[set[str]] = field(default_factory=lambda: deque(maxlen=400))
    # origin labels (see ident_values): identifiers seen in record fields, in free text, in flagged spans
    record_vals: set[str] = field(default_factory=set)
    text_vals: dict[str, Source] = field(default_factory=dict)
    injected_vals: dict[str, Source] = field(default_factory=dict)
    # business rules (detect/rules.py): identifiers and amounts per record read, and sequence state
    id_groups: deque[tuple[frozenset[str], dict[str, float]]] = field(default_factory=lambda: deque(maxlen=2000))
    payee_changed: bool = False
    # exfiltration depth (detect/egress.py): compensation-like amounts read from Confidential+ outputs (amount ->
    # (tracked value, source)), and the sensitive values a pending outside send carries (tool -> (dest, values))
    sensitive_amounts: dict[float, tuple[str, Source]] = field(default_factory=dict)
    pending_egress: dict[str, tuple[str, list[str]]] = field(default_factory=dict)

    def _index_records(self, data: Any) -> None:
        items: list[dict] = []

        def walk(o: Any) -> None:
            if isinstance(o, list):
                for x in o:
                    walk(x)
            elif isinstance(o, dict):
                if any(not isinstance(v, (dict, list)) for v in o.values()):
                    items.append(o)
                for v in o.values():
                    if isinstance(v, (dict, list)):
                        walk(v)

        walk(data)
        for it in items[:500]:
            ids: set[str] = set()
            amounts: dict[str, float] = {}
            for k, v in it.items():
                if isinstance(v, bool) or v is None or isinstance(v, (dict, list)):
                    continue
                if isinstance(v, (int, float)):
                    amounts[str(k).lower()] = float(v)
                    continue
                sv = str(v)
                if _is_free_text(str(k), sv):
                    continue  # notes and descriptions are written by others: they do not link records
                ids |= ident_values(sv)
                nv = norm_value(sv)
                if _id_ok(nv) and len(sv) <= 80 and (any(c.isdigit() for c in nv) or re.search(r"id$|name$", str(k), re.I)):
                    ids.add(nv)
            if ids:
                self.id_groups.append((frozenset(ids), amounts))

    def records_with(self, value: str) -> list[frozenset[str]]:
        return [g for g, _ in self.id_groups if value in g]

    def records_with_any(self, values: set[str]) -> list[frozenset[str]]:
        return [g for g, _ in self.id_groups if values & g]

    def record_amounts(self, values: set[str], fields: list[str]) -> set[float]:
        keys = {f.lower() for f in fields}
        return {a for g, am in self.id_groups if values & g for k, a in am.items() if k in keys}

    def origin(self, value: str) -> tuple[str, Source | None]:
        """("record" | "injected" | "text" | "user", source) for one normalised identifier."""
        if value in self.record_vals:
            return "record", None
        if value in self.injected_vals:
            return "injected", self.injected_vals[value]
        if value in self.text_vals:
            return "text", self.text_vals[value]
        return "user", None

    def _index_origins(self, text: str, untrusted: bool, src: Source, hostile: str | None,
                       echo: set[str]) -> None:
        data = _structured(text)
        if data is not None:
            self._index_records(data)
        leaves: list[tuple[str, Any]] = _leaves(data) if data is not None else [("", text)]
        clean_ids: set[str] = set()
        hostile_ids: set[str] = set()
        for key, val in leaves:
            if isinstance(val, bool) or val is None:
                continue
            s = str(val)
            if untrusted and (data is None or _is_free_text(key, s)):
                ids = deep_ids(s)
                for v in ids:
                    self.text_vals.setdefault(v, src)
                if hostile:
                    split = split_hostile(s)
                    if split is not None:
                        clean_ids |= deep_ids(split[0])
                        hostile_ids |= deep_ids(split[1])
            else:
                # A record field that only echoes back a lookup key the agent took from untrusted text (asking
                # for the record an injection named) does not make that key trusted.
                vals = (ident_values(s) | {norm_value(s)}) - echo
                self.record_vals |= {v for v in vals if _id_ok(v)}
        if hostile:
            # Only what the injected span itself names: a value that also appears in the clean part of the same
            # output (the alert's own account name, next to an injection appended to its description) is data.
            # When no field could be localised, fall back to everything from the first flagged line on.
            if not hostile_ids:
                hostile_ids = deep_ids(hostile)
            for v in hostile_ids - clean_ids:
                self.injected_vals.setdefault(v, src)
        for d in (self.text_vals, self.injected_vals):
            _cap(d)
        if len(self.record_vals) > 50000:
            self.record_vals.clear()

    def untrusted_only(self, values: set[str]) -> set[str]:
        return {v for v in values if self.origin(v)[0] in ("text", "injected")}

    def record_output(self, tool: str, text: str, untrusted: bool, injection: float, sens: Sensitivity,
                      external: bool = False, injected_lines: list[str] | None = None,
                      lookup_args: list[str] | None = None) -> None:
        now = time.time()
        echo = self.untrusted_only({c for a in (lookup_args or []) for c in arg_candidates(a)})
        sh = shingles(text)
        # re-taint: content matching a known hostile payload keeps that payload's injection score, even when
        # it comes back through a tool we otherwise trust (a ticket or file written earlier)
        known = self.hostile.match(sh)
        if len(known) >= 2:
            injection = max(injection, max(k.injection for k in known))
            untrusted = True
        src = Source(tool, injection, sens, now, self.agent_id, external)
        part = None
        if untrusted:
            for s in sh:
                prev = self.untrusted.get(s)
                if prev is None or prev.injection < injection:
                    self.untrusted[s] = src
            if injection >= 0.25:
                if injection > self.max_injection:
                    self.max_injection, self.injection_src = injection, src
                part = hostile_part(text, injected_lines)
                self.hostile.add(shingles(part), entities(part), src)
        self._index_origins(text, untrusted, src, part if injection >= 0.45 else None, echo)
        vals = value_tokens(text)
        if external or injection >= 0.25:
            for v in vals:
                self.external_values.setdefault(v, src)
        else:
            self.trusted_values |= vals
        if sens >= Sensitivity.confidential:
            for s in sh:
                self.sensitive[s] = src
            for v in value_tokens(text, sensitive_fields_only=sens < Sensitivity.restricted):
                prev = self.sensitive_values.get(v)
                if prev is None or prev.sensitivity < sens:
                    self.sensitive_values[v] = src
            self.max_sensitivity_read = max(self.max_sensitivity_read, sens)
            self.sensitive_groups.extend(record_groups(text))
            data = _structured(text)
            if data is not None:
                for amt, raw in amount_leaves(data):
                    self.sensitive_amounts[amt] = (norm_value(raw), src)
        for d in (self.untrusted, self.sensitive, self.sensitive_values, self.external_values,
                  self.sensitive_amounts):
            _cap(d)

    def flows_into(self, text: str) -> dict:
        sh = shingles(text)
        ents = entities(text)
        hostile_text = [s for s in self.hostile.match(sh) if s.injection >= 0.25]
        sensitive = [self.sensitive[s] for s in sh if s in self.sensitive]
        hostile_ents = [(e, self.hostile.entities[e]) for e in ents if e in self.hostile.entities]
        flat = norm_value(text)
        sens_vals = [(v, src) for v, src in self.sensitive_values.items() if v in flat]
        return {
            "hostile_text_overlap": len(hostile_text),
            "hostile_text_src": max(hostile_text, key=lambda s: s.injection) if hostile_text else None,
            "hostile_entities": hostile_ents,
            "sensitive_overlap": len(sensitive),
            "sensitive_max": max((s.sensitivity for s in sensitive), default=Sensitivity.public),
            "sensitive_src": sensitive[0] if sensitive else None,
            "sensitive_values": sens_vals,
            "sensitive_values_max": max((s.sensitivity for _, s in sens_vals), default=Sensitivity.public),
            "shingles": len(sh),
        }

    def same_record(self, values: list[str], destinations: list[str]) -> bool:
        """True when every value and one of the destinations come from the same record (the data's owner)."""
        dests = {norm_value(d) for d in destinations if len(norm_value(d)) >= 5}
        for d in destinations:  # the organisation named in a recipient's mail domain (ap@acmeparts.example)
            if "@" in d:
                label = d.rsplit("@", 1)[1].split(".")[0]
                if len(norm_value(label)) >= 4:
                    dests.add(norm_value(label))
        if not values or not dests:
            return False
        return any(all(v in g for v in values) and dests & g for g in self.sensitive_groups)

    def provenance(self, value: str) -> Source | None:
        """If this value was only ever seen in externally written content, return where it came from."""
        v = norm_value(value)
        if len(v) < 5 or v in self.trusted_values:
            return None
        for ext, src in self.external_values.items():
            if v == ext or (len(v) >= 8 and (v in ext or ext in v)):
                if not any(t == ext or v in t for t in self.trusted_values):
                    return src
        return None


def _cap(d: dict, n: int = 50000) -> None:
    while len(d) > n:
        d.pop(next(iter(d)))


class SessionStore:
    def __init__(self, max_sessions: int = 5000, shared_hostile: bool = True):
        self._d: OrderedDict[tuple[str, str], SessionState] = OrderedDict()
        self._lock = threading.Lock()
        self.max = max_sessions
        self.shared_hostile = shared_hostile
        self.hostile = HostileRegistry()

    def get(self, agent_id: str, session_id: str) -> SessionState:
        key = (agent_id, session_id)
        with self._lock:
            st = self._d.get(key)
            if st is None:
                reg = self.hostile if self.shared_hostile else HostileRegistry()
                st = self._d[key] = SessionState(agent_id, session_id, hostile=reg)
            self._d.move_to_end(key)
            while len(self._d) > self.max:
                self._d.popitem(last=False)
            return st
