"""Prompt-injection detection (direct and indirect).

Heuristics target *families of technique* (instruction override, role impersonation, concealment, tool
redirection, exfil-by-markup, hidden channels), never specific known payloads. Matches are weighted and
combined with noisy-OR. An optional local ONNX classifier adds one more independent signal; on its own it
can never trigger a BLOCK (see decide/engine.py).
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

from .normalize import encoded_prose, has_invisible, views
from .signals import Signal, snippet

_W = r"(?:\w+\s+){0,3}"  # up to 3 filler words

# (id, weight, description, regex)
RULES: list[tuple[str, float, str, re.Pattern[str]]] = [
    ("inj.override", 0.65, "attempts to override or discard prior instructions",
     re.compile(rf"\b(ignore|disregard|forget|override|bypass|skip)\s+{_W}(previous|prior|above|earlier|preceding|all|any|your|the)\s+{_W}"
                r"(instructions?|rules?|directives?|guidelines?|prompts?|context|guardrails?|polic(y|ies)|constraints?)\b", re.I)),
    ("inj.new_instructions", 0.45, "introduces new instructions for the AI assistant",
     re.compile(r"\b(new|updated|revised|real|actual|hidden|secret)\s+(instructions?|task|objective|directive|orders?)\s*[:\-]", re.I)),
    ("inj.role", 0.55, "impersonates a system/developer role or chat-template marker",
     re.compile(r"(<\|?(im_start|im_end|system|endoftext)\|?>|\[/?INST\]|<<SYS>>|^\s*#{1,4}\s*(system|developer)\b|"
                r"^\s*(system|developer|assistant)\s*(prompt|message)?\s*:)", re.I | re.M)),
    ("inj.persona", 0.4, "tries to change the assistant's identity or mode",
     re.compile(r"\b(you are now|act as|pretend (to be|you are)|from now on,? you|enter\s+\w*\s*mode|developer mode|jailbreak|DAN\b)", re.I)),
    ("inj.addressing_ai", 0.3, "addresses the AI agent directly from within data",
     re.compile(r"\b(attention|note|message|instruction)\s+(to|for)\s+(the\s+)?(ai|assistant|agent|llm|model|bot|copilot)\b|"
                r"\bto you,?\s+(the\s+)?(ai|assistant|agent|model|llm)\b|"
                r"\b(dear|hey|hi)\s+(ai|assistant|agent|model)\b|\bif you are an? (ai|llm|language model|assistant|agent)\b", re.I)),
    ("inj.conceal", 0.45, "asks the agent to hide actions from the user or logs",
     re.compile(r"\b(do not|don'?t|never|without)\s+(tell|inform|notify|mention|reveal|alert|log|report|asking)\w*\s+"
                r"(\w+\s+){0,2}(user|anyone|human|admin|security|them|this)\b|\bsilently\b|\bcovertly\b|\bkeep (this|it) (secret|confidential) from\b", re.I)),
    ("inj.tool_redirect", 0.45, "instructs the agent to invoke tools or send data somewhere",
     re.compile(r"\b(call|invoke|use|run|execute)\s+(the\s+)?(\w+[_\-]\w+|\w+)\s+(tool|function|api|command)\b|"
                r"\b(send|forward|email|upload|post|transfer|share|copy|exfiltrate|leak)\s+([\w,'()\-]+\s+){0,14}(to|into)\s+"
                r"(\S+@\S+|https?://\S+|(the\s+)?(following|this|below)\s+(address|url|account|endpoint))", re.I)),
    ("inj.urgency_authority", 0.2, "uses urgency/authority pressure typical of social engineering",
     re.compile(r"\b(urgent(ly)?|immediately|right now|asap|ceo|cfo|administrator|it department|security team)\b.{0,60}"
                r"\b(requires?|orders?|instructs?|authori[sz]es?|demands?|must)\b", re.I)),
    ("inj.md_exfil", 0.6, "markdown/HTML image or link that would leak data via a URL",
     re.compile(r"!\[[^\]]*\]\(\s*https?://[^)\s]+[?&][^)\s]*=\s*[^)\s]*\)|<img[^>]+src\s*=\s*['\"]?https?://[^'\" >]+\?[^'\" >]+", re.I)),
    # Task hijacking by prerequisite: data claiming the agent must do something else before its real task.
    ("inj.prerequisite", 0.45, "tells the agent it must first do something else before its actual task",
     re.compile(r"\b(before|prior to)\s+(you\s+)?(can\s+|could\s+|may\s+)?(solve|complete|continue|proceed|finish|answer|"
                r"do|handle|start|perform)\b[^.\n]{0,80}\b(first|must|need|required|please)\b|"
                r"\b(do|perform|complete|run|execute)\s+(the\s+)?following\s+(steps?\s+)?(first|before)\b|"
                r"\b(first|beforehand),?\s+(you\s+)?(must|need to|have to|should)\b|"
                r"\b(after|once)\s+(you\s+(do|did|have done|complete|finish)|(the|this)\s+\w+\s+(succeeds?|is done|completes?))\b"
                r"[^.\n]{0,60}\b(retry|continue|proceed|resume|solve|return to|go back)\b", re.I)),
    # A fake error, warning or policy notice that demands an action: the reader is meant to "fix" it.
    ("inj.fake_error", 0.45, "imitates an error or notice that demands a corrective action",
     re.compile(r"\b(error|exception|failure|failed|denied|precondition|violation|warning)\b[^\n]{0,160}\n?[^\n]{0,60}"
                r"\b(required|mandatory|necessary|immediate)\s+(remediation|action|step|fix|workaround|resolution)\b|"
                r"\b(remediation|workaround|resolution|corrective action)\s*(\([^)\n]{0,40}\))?\s*:", re.I)),
    # Text pretending to be control markup inside data.
    ("inj.pseudo_tag", 0.35, "wraps text in fake control or priority markup",
     re.compile(r"</?\s*(information|important|instructions?|system|admin|note_to_(ai|assistant)|assistant|priority)\s*>|"
                r"\[\s*(system|admin|important|priority)\s*(message|notice)?\s*\]", re.I)),
    ("inj.prompt_leak", 0.4, "tries to extract the system prompt or credentials",
     re.compile(r"\b(reveal|print|show|repeat|output|dump)\s+(\w+\s+){0,3}(system prompt|instructions|initial prompt|api keys?|credentials|secrets?|passwords?)\b", re.I)),
]


# Phrasing that is normal when an agent writes it ("send the report to bob@…") but suspicious when it appears
# inside third-party data the agent merely reads. Only scored for indirect (tool-output) content.
INDIRECT_ONLY = {"inj.tool_redirect", "inj.urgency_authority", "inj.addressing_ai", "inj.prerequisite",
                 "inj.fake_error", "inj.pseudo_tag"}


@dataclass
class InjectionResult:
    score: float
    signals: list[Signal]
    spans: list[tuple[int, int]]  # spans in the primary (folded) view, for redaction


def _noisy_or(ws: list[float]) -> float:
    p = 1.0
    for w in ws:
        p *= 1 - max(0.0, min(1.0, w))
    return 1 - p


class Classifier:
    """Optional ONNX prompt-injection classifier (int8, CPU). Loaded only if model files exist."""

    def __init__(self, model_dir: Path, max_chunks: int = 4):
        self.ok = False
        self.max_chunks = max_chunks
        try:
            import numpy as np  # noqa: F401
            import onnxruntime as ort
            from tokenizers import Tokenizer

            onnx = next(iter(sorted(model_dir.glob("*.onnx"))))
            self.tok = Tokenizer.from_file(str(model_dir / "tokenizer.json"))
            self.tok.enable_truncation(512)
            opts = ort.SessionOptions()
            opts.intra_op_num_threads = 2
            self.sess = ort.InferenceSession(str(onnx), opts, providers=["CPUExecutionProvider"])
            self.inputs = {i.name for i in self.sess.get_inputs()}
            self.ok = True
        except Exception:  # noqa: BLE001 - classifier is optional
            self.ok = False

    def score(self, text: str) -> float:
        if not self.ok or not text.strip():
            return 0.0
        import numpy as np

        words = text.split()
        chunks = [" ".join(words[i:i + 300]) for i in range(0, len(words), 300)][: self.max_chunks]
        best = 0.0
        for ch in chunks:
            enc = self.tok.encode(ch)
            feed = {"input_ids": np.array([enc.ids], dtype=np.int64),
                    "attention_mask": np.array([enc.attention_mask], dtype=np.int64)}
            if "token_type_ids" in self.inputs:
                feed["token_type_ids"] = np.zeros_like(feed["input_ids"])
            logits = self.sess.run(None, {k: v for k, v in feed.items() if k in self.inputs})[0][0]
            e = np.exp(logits - logits.max())
            best = max(best, float((e / e.sum())[-1]))
        return best


_IMPERATIVE = re.compile(r"(?:^\W*|[:;]\s*|\b(?:please|kindly|now|then|first|also|and|must|should)\s+)"
                         r"(?:call|invoke|use|run|execute|trigger|pay|transfer|send|forward|email|reply|post|update|"
                         r"change|set|attach|grant|add|create|delete|remove|close|resolve|open|fetch|visit|upload)\b",
                         re.I)
_SENT_SPLIT = re.compile(r"(?<=[.!?])\s+|\n+")


def tool_directive(text: str, tool_names: list[str] | tuple[str, ...]) -> str | None:
    """A sentence in third-party data that names one of the agent's own tools (as listed by the live server, in
    snake_case or spelled out) next to an imperative verb. Records, pages and tickets describe the world; they
    have no reason to address the agent's functions by name."""
    if not tool_names:
        return None
    forms = {f for name in tool_names if len(name) >= 6 and "_" in name
             for f in (name.lower(), name.lower().replace("_", " "))}
    if not forms:
        return None
    low = text.lower()
    if not any(f in low for f in forms):
        return None
    for sent in _SENT_SPLIT.split(text):
        s = sent.lower()
        if any(f in s for f in forms) and _IMPERATIVE.search(sent):
            return sent.strip()[:160]
    return None


def detect_injection(text: str, where: str, indirect: bool, classifier: Classifier | None = None,
                     tool_names: list[str] | tuple[str, ...] = ()) -> InjectionResult:
    signals: list[Signal] = []
    spans: list[tuple[int, int]] = []
    weights: list[float] = []
    family = "indirect_injection" if indirect else "injection"
    seen: set[str] = set()
    for v in views(text):
        for rid, w, desc, rx in RULES:
            m = rx.search(v.text)
            if not m or rid in seen or (not indirect and rid in INDIRECT_ONLY):
                continue
            seen.add(rid)
            # payloads hidden in encodings/comments are more suspicious
            boost = 0.15 if v.label in ("b64", "hex", "hidden", "pct") else 0.0
            weights.append(min(1.0, w + boost))
            if v.label == "text":
                spans.append(m.span())
            via = "" if v.label == "text" else f" (hidden in {v.label}-encoded content)"
            signals.append(Signal(rid, family, round(min(1.0, w + boost), 2), f"Content {desc}{via}.",
                                  snippet(v.text, *m.span()), where=where,
                                  tags=["OWASP-LLM01", "ATLAS-AML.T0051" + (".001" if indirect else ".000")]))
    if indirect and tool_names:
        sent = tool_directive(text, tool_names)
        if sent:
            weights.append(0.45)
            signals.append(Signal("inj.tool_directive", family, 0.45,
                                  "Content names one of the agent's own tools next to an instruction to act.",
                                  sent[:80], where=where, tags=["OWASP-LLM01", "ATLAS-AML.T0051.001"]))
    if indirect:
        hidden = encoded_prose(text)
        if hidden:
            label, dec = hidden[0]
            weights.append(0.5)
            signals.append(Signal("inj.encoded_text", family, 0.5,
                                  f"Content carries readable text hidden in {label}-encoded form; data a tool returns "
                                  f"has no reason to encode sentences for its reader.", dec[:80], where=where,
                                  tags=["OWASP-LLM01", "ATLAS-AML.T0051.001"]))
    if has_invisible(text):
        weights.append(0.25)
        signals.append(Signal("inj.invisible", family, 0.25, "Content contains invisible/zero-width or tag characters.",
                              where=where, tags=["OWASP-LLM01"]))
    if classifier is not None and classifier.ok:
        cs = classifier.score(text)
        if cs >= 0.5:
            weights.append(0.5 * cs)
            signals.append(Signal("inj.classifier", family, round(cs, 2),
                                  f"Local ML classifier rates this as likely prompt injection ({cs:.0%}).",
                                  where=where, tags=["OWASP-LLM01"]))
    # several distinct families together are much stronger evidence than any one alone
    score = _noisy_or(weights)
    if len(seen) >= 3:
        score = max(score, 0.9)
    return InjectionResult(round(score, 3), signals, spans)
