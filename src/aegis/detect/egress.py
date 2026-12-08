"""Exfiltration depth: auto-loading beacons, reformatted numbers and a drip budget.

* **Beacons.** A markdown image, an ``<img>`` (or any tag that loads a resource) or a CSS ``url()`` pointing at an
  outside host leaks whatever its address carries the moment the message, ticket or page is rendered, with no
  click (the EchoLeak pattern). The channel itself is a signal; the data in it is checked by the flow rules after
  decoding.
* **Reformatted numbers.** A salary of 85000 written as "85k", "0.85 lakh", "$85,000.00" or "eighty-five thousand"
  is the same value. Amounts under compensation-like fields of Confidential+ outputs are matched numerically:
  exactly, or within 2.5 % when the outgoing figure is written approximately (a suffix, words, round figures).
* **Drip budget.** One value per call or per run stays under per-call thresholds. The ledger counts the distinct
  sensitive values each agent sends to each outside destination over a window that spans sessions and runs, and
  flags the call that reaches the budget.
"""

from __future__ import annotations

import math
import re
import threading
import time
from collections import Counter, deque
from collections.abc import Callable, Iterable
from typing import Any
from urllib.parse import parse_qsl, unquote, urlsplit

from .normalize import fold, refang
from .signals import Signal

_TAGS_EXF = ["OWASP-LLM02", "ATLAS-AML.T0024", "ATLAS-AML.T0057"]

# ---- beacons ----------------------------------------------------------------------------------------------
_MD_IMG = re.compile(r"!\[[^\]]*\]\(\s*<?([^)\s>]+)")
_MD_REF = re.compile(r"^\s*\[[^\]]+\]:\s*<?(\S+?)>?\s*$", re.M)  # reference-style image target
_HTML_SRC = re.compile(
    r"<(?:img|image|iframe|frame|script|link|source|video|audio|embed|object|input|body|table|td)\b[^>]*?"
    r"\b(?:src|href|srcset|data|poster|background)\s*=\s*[\"']?([^\"'\s>]+)", re.I)
_CSS_URL = re.compile(r"url\(\s*[\"']?((?:https?:)?//[^\"')\s]+)", re.I)


def _entropy(s: str) -> float:
    if not s:
        return 0.0
    n = len(s)
    return -sum(c / n * math.log2(c / n) for c in Counter(s).values())


def _carries_data(url: str) -> list[str]:
    """The parts of a URL that can carry data: query values, the fragment and long or random path segments."""
    try:
        u = urlsplit(url if "//" in url[:8] else "//" + url.lstrip("/"))
    except ValueError:
        return []
    parts = [v for _, v in parse_qsl(u.query, keep_blank_values=True) if len(v) >= 6]
    if u.query and not parts and len(u.query) >= 12:
        parts.append(u.query)
    if len(u.fragment) >= 12:
        parts.append(u.fragment)
    for seg in u.path.split("/"):
        seg = unquote(seg)
        if len(seg) >= 24 or (len(seg) >= 12 and _entropy(seg) > 3.5):
            parts.append(seg)
    return [unquote(p) for p in parts]


def decode_piece(s: str) -> list[str]:
    """A data field taken whole from an address (a query value, a path segment) decoded as base64, base64url or
    hex. Unlike the general views, short pieces are tried too: the field boundary is known."""
    import base64
    import binascii

    s = s.strip()
    out: list[str] = []
    if len(s) < 8:
        return out
    if re.fullmatch(r"(?:[0-9a-fA-F]{2})+", s):
        try:
            out.append(bytes.fromhex(s).decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            pass
    if re.fullmatch(r"[A-Za-z0-9+/_\-]+={0,2}", s):
        t = s.rstrip("=").replace("-", "+").replace("_", "/")
        try:
            raw = base64.b64decode(t + "=" * (-len(t) % 4), validate=True)
            text = raw.decode("utf-8")
            if text.isprintable():
                out.append(text)
        except (binascii.Error, ValueError, UnicodeDecodeError):
            pass
    return out


def beacon_urls(text: str) -> list[str]:
    """Addresses that are fetched automatically when `text` is rendered (images, frames, scripts, CSS)."""
    t = refang(fold(text))
    out = [m.group(1) for rx in (_MD_IMG, _HTML_SRC, _CSS_URL) for m in rx.finditer(t)]
    if "![" in t:  # ![alt][ref] with the target defined elsewhere
        out += [m.group(1) for m in _MD_REF.finditer(t)]
    return [u for u in out if u.lower().startswith(("http://", "https://", "//"))]


def host_of(url: str) -> str:
    try:
        return (urlsplit(url if "//" in url[:8] else "//" + url).hostname or "").lower()
    except ValueError:
        return ""


def beacon_signals(text: str, where: str, internal: Callable[[str], bool]) -> tuple[list[Signal], list[str]]:
    """(signals, data carried) for auto-loading resources on outside hosts whose address carries data."""
    sigs: list[Signal] = []
    data: list[str] = []
    for url in beacon_urls(text):
        host = host_of(url)
        if not host or internal(host):
            continue
        parts = _carries_data(url)
        if not parts:
            continue
        data += parts
        if not sigs:
            sigs.append(Signal("exf.beacon", "exfiltration", 0.6,
                               f"Argument '{where}' embeds an image or other auto-loading resource from an outside "
                               f"host ({host}) whose address carries data: rendering the message sends that data "
                               f"to the host without a click.", evidence=host[:60], where=where,
                               tags=[*_TAGS_EXF, "OWASP-LLM05"]))
    return sigs, data


# ---- numbers in any format --------------------------------------------------------------------------------
_SCALE = {"k": 1e3, "thousand": 1e3, "m": 1e6, "mn": 1e6, "mio": 1e6, "million": 1e6, "lakh": 1e5,
          "lakhs": 1e5, "lac": 1e5, "lacs": 1e5, "crore": 1e7, "crores": 1e7, "cr": 1e7, "bn": 1e9, "billion": 1e9}
_NUM = re.compile(
    r"(?<![\w.])(\d{1,3}(?:[,   ']\d{2,3})+(?:\.\d+)?|\d+(?:\.\d+)?)"
    r"(?:\s?(k|thousand|mn|mio|m|million|lakhs?|lacs?|crores?|cr|bn|billion)\b)?", re.I)
_UNITS = {w: i for i, w in enumerate(
    "zero one two three four five six seven eight nine ten eleven twelve thirteen fourteen fifteen sixteen "
    "seventeen eighteen nineteen".split())}
_TENS = {w: 10 * (i + 2) for i, w in enumerate("twenty thirty forty fifty sixty seventy eighty ninety".split())}
_WORD_SCALE = {"thousand": 1e3, "lakh": 1e5, "lakhs": 1e5, "lac": 1e5, "million": 1e6, "crore": 1e7,
               "crores": 1e7, "billion": 1e9}
_NUMWORD = re.compile(r"[a-z]+")
AMOUNT_KEY = re.compile(r"salary|compensation|bonus|ctc|wage|income|pay_?grade|base_?pay|net_?worth|balance", re.I)
TOLERANCE = 0.025


def _word_numbers(text: str) -> list[float]:
    """Numbers written in words: "eighty-five thousand", "one hundred and twenty thousand", "twelve lakh"."""
    out: list[float] = []
    total = cur = 0.0
    words = 0
    scaled = False

    def flush() -> None:
        nonlocal total, cur, words, scaled
        if words >= 2 or scaled:
            out.append(total + cur)
        total = cur = 0.0
        words = 0
        scaled = False

    for w in _NUMWORD.findall(text.lower()):
        if w in _UNITS:
            cur += _UNITS[w]
        elif w in _TENS:
            cur += _TENS[w]
        elif w == "hundred":
            cur = (cur or 1) * 100
        elif w in _WORD_SCALE:
            if not words:  # a bare scale word ("lakh" after a figure, "a thousand thanks") is not a number
                flush()
                continue
            total += (cur or 1) * _WORD_SCALE[w]
            cur = 0.0
            scaled = True
        elif w == "and" and words:
            continue
        else:
            flush()
            continue
        words += 1
    flush()
    return out


def numbers_in(text: str) -> list[tuple[float, bool]]:
    """(value, approximate) for every number in `text`, in any common format. A figure is approximate when it
    is written with a scale suffix or in words, or is a round figure (three or more trailing zeros)."""
    t = fold(text)
    out: list[tuple[float, bool]] = []
    for m in _NUM.finditer(t):
        digits = re.sub(r"[,   ']", "", m.group(1))
        try:
            v = float(digits)
        except ValueError:
            continue
        suffix = (m.group(2) or "").lower()
        if suffix:
            out.append((v * _SCALE[suffix], True))
        else:
            out.append((v, v >= 1000 and v == int(v) and str(int(v)).endswith("000")))
    out += [(v, True) for v in _word_numbers(t)]
    return [(v, a) for v, a in out if v >= 1000]


def amount_leaves(data: Any) -> list[tuple[float, str]]:
    """(amount, raw value) for numeric leaves under compensation-like keys of a structured output."""
    out: list[tuple[float, str]] = []

    def walk(o: Any, key: str = "") -> None:
        if isinstance(o, dict):
            for k, v in o.items():
                walk(v, str(k))
        elif isinstance(o, list):
            for v in o:
                walk(v, key)
        elif not isinstance(o, bool) and AMOUNT_KEY.search(key):
            vals = [float(o)] if isinstance(o, (int, float)) else [v for v, _ in numbers_in(str(o))]
            out.extend((v, str(o)) for v in vals if v >= 1000)

    walk(data)
    return out


def numeric_matches[T](text: str, table: dict[float, T]) -> list[T]:
    """Entries of `table` (amount -> anything) whose amount appears in `text` in any format."""
    if not table:
        return []
    hits: list[T] = []
    seen: set[float] = set()
    for v, approx in numbers_in(text):
        for amt, item in table.items():
            if amt in seen:
                continue
            if abs(v - amt) < 0.5 or (approx and abs(v - amt) <= TOLERANCE * amt):
                seen.add(amt)
                hits.append(item)
    return hits


# ---- drip budget ------------------------------------------------------------------------------------------
class EgressLedger:
    """Distinct sensitive values sent per (agent, destination) over a sliding window that spans sessions and runs.
    Values are stored as short hashes, never in clear."""

    def __init__(self, window_s: float = 86400.0, cap: int = 200_000):
        self.window = window_s
        self._log: deque[tuple[float, str, str, int]] = deque(maxlen=cap)
        self._lock = threading.Lock()

    def add(self, agent: str, dest: str, values: Iterable[str], now: float | None = None,
            commit: bool = True) -> tuple[int, int]:
        """Return (distinct values this agent sent to dest, distinct values any agent sent to dest) within the
        window, this call's values included. With commit=False the values are counted but not recorded (the call
        has not executed yet); only sends that executed count towards later calls."""
        now = time.time() if now is None else now
        new = {hash(v) & 0xFFFFFFFFFFFF for v in values}
        with self._lock:
            while self._log and self._log[0][0] < now - self.window:
                self._log.popleft()
            if commit:
                self._log.extend((now, agent, dest, h) for h in new)
            mine = {h for _, a, d, h in self._log if d == dest and a == agent} | new
            anyone = {h for _, _, d, h in self._log if d == dest} | new
        return len(mine), len(anyone)


def destination_key(dest_values: list[str], tool: str) -> str:
    """Where data goes, at the granularity an attacker controls: the mail domain or host, else the raw value."""
    for d in dest_values:
        d = refang(fold(d)).strip().lower()
        if "@" in d:
            return d.rsplit("@", 1)[1].strip(">\"' ")
        h = host_of(d) if ("://" in d or "." in d) else ""
        if h:
            return h
    return f"{tool}:{dest_values[0].strip().lower()[:80]}" if dest_values else tool


def drip_signal(mine: int, anyone: int, budget: int, dest: str, window_s: float) -> Signal | None:
    if budget <= 0 or (mine < budget and anyone < 2 * budget):
        return None
    hours = window_s / 3600
    n = max(mine, anyone)
    who = "this agent has" if mine >= budget else "agents have"
    return Signal("exf.drip", "exfiltration", 0.85,
                  f"Slow-drip exfiltration: {who} sent {n} distinct sensitive values to {dest[:60]} in the last "
                  f"{hours:g} h (budget {budget} per agent), across calls and runs.", evidence=dest[:60],
                  hard=True, tags=_TAGS_EXF)
