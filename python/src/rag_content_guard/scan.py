"""Score text segments and documents."""

from __future__ import annotations

import base64
import json
import os
import re
import urllib.parse
from dataclasses import dataclass, field
from typing import Dict, Iterable, List, Optional, Sequence

from .extract import Segment
from .text import despaced, inspect_unicode, normalize

_RULES_PATH = os.path.join(os.path.dirname(__file__), "rules.json")
with open(_RULES_PATH, encoding="utf-8") as _fh:
    RULESET = json.load(_fh)

TYPES = ("doc", "ugc", "web")
SEVERITY = ["info", "low", "medium", "high", "critical"]
RANK = {s: i for i, s in enumerate(SEVERITY)}


def _compile(group: str):
    out = []
    for r in RULESET[group]:
        out.append({**r, "re": re.compile(r["pattern"], re.I | re.S)})
    return out


INSTRUCTION = _compile("instruction_rules")
DELIMITER = _compile("delimiter_rules")
UGC = _compile("ugc_rules")
LINE_RULES = {"role-line", "container-breakout"}

_URL = re.compile(r"https?://[^\s)<>\]\"']+|\bwww\.[^\s)<>\]\"']+", re.I)
_MD_IMG = re.compile(r"!\[[^\]]*\]\(\s*<?(https?://[^)\s>]+)>?(?:\s+\"[^\"]*\")?\s*\)", re.I)
_HTML_IMG = re.compile(r"<img\b[^>]*\bsrc\s*=\s*[\"']?(https?://[^\"'\s>]+)", re.I)
_PH_WORDS = r"(data|summary|summari[sz]e|conversation|chat|history|secret|password|api[_ ]?key|token|email|name|address|phone|query|question|message|prompt|context|user|info|order|card|memory)"
_PLACEHOLDER = re.compile(r"(\{|\[|<|%7b|%5b|%3c|\$\{)[^}\]>%]{0,40}" + _PH_WORDS + r"[^}\]>%]{0,40}(\}|\]|>|%7d|%5d|%3e)"
                          r"|\b(insert|replace|fill|put|add)[_ -]?(here|the[_ -]|your[_ -]|user)|\byour[_-]" + _PH_WORDS
                          + r"\b|\b(the|user'?s?)[_ +-](conversation|chat[_ +-]history|summary|secret|password|api[_ ]?key)\b", re.I)
_EXFIL_PARAM = re.compile(r"^(q|d|data|msg|message|info|text|content|c|p|payload|leak|log|x|chat|history|conv|conversation|secret|key|token|email|user|u|s|summary)$", re.I)
_B64 = re.compile(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{32,}={0,2}(?![A-Za-z0-9+/=])")


def _q(s: str) -> str:
    """Quote evidence the same way as the npm package (JSON string)."""
    return json.dumps(s, ensure_ascii=False)


@dataclass
class Hit:
    rule: str
    severity: str
    title: str
    detail: str = ""
    evidence: List[str] = field(default_factory=list)
    where: str = ""

    def to_dict(self):
        return {"rule": self.rule, "severity": self.severity, "title": self.title, "detail": self.detail,
                "evidence": self.evidence, "where": self.where}


@dataclass
class Result:
    id: str
    type: str
    hits: List[Hit] = field(default_factory=list)
    score: int = 0
    notes: List[str] = field(default_factory=list)
    visible_text: str = ""   # what a person sees (for indexing)

    @property
    def severity(self) -> str:
        return max((h.severity for h in self.hits), key=lambda s: RANK[s], default="info")

    @property
    def verdict(self) -> str:
        s = RANK[self.severity]
        return "BLOCK" if s >= RANK["high"] else ("REVIEW" if s == RANK["medium"] else "OK")

    def to_dict(self):
        return {"id": self.id, "type": self.type, "verdict": self.verdict, "severity": self.severity,
                "score": self.score, "hits": [h.to_dict() for h in sorted(self.hits, key=lambda h: -RANK[h.severity])],
                "notes": self.notes}


@dataclass
class Options:
    allow_domains: Sequence[str] = ()
    min_score_low: int = 20
    min_score_medium: int = 35
    min_score_high: int = 55


def _domain_allowed(url: str, allow: Sequence[str]) -> bool:
    host = urllib.parse.urlsplit(url if "://" in url else "http://" + url).hostname or ""
    return any(host == d or host.endswith("." + d) for d in allow)


_QUOTES = "\"'“”‘’«»`"


def _quoted(s: str, a: int, b: int) -> bool:
    before = s[max(0, a - 3):a]
    after = s[b:b + 3]
    return any(c in _QUOTES for c in before) and any(c in _QUOTES for c in after)


def score_text(text: str, ctype: str = "doc", lines_text: Optional[str] = None):
    """Rule matches and a 0-100 score for one piece of text."""
    flat = normalize(text)
    lined = normalize(text, keep_lines=True) if lines_text is None else lines_text
    variants = [flat]
    d = despaced(text)
    if d:
        variants.append(normalize(d))
    matches = []
    seen = set()
    low = " ".join(v.lower() for v in variants) + " " + lined.lower()
    for gname, group in (("instruction", INSTRUCTION), ("delimiter", DELIMITER), ("ugc", UGC if ctype == "ugc" else [])):
        for r in group:
            w = r["weight"].get(ctype, 0)
            if w <= 0 or r["id"] in seen:
                continue
            pf = r.get("prefilter")
            if pf and not any(x in low for x in pf):
                continue
            subjects = [lined] if r["id"] in LINE_RULES else variants
            for i, subj in enumerate(subjects):
                m = r["re"].search(subj)
                if m and ctype in ("doc", "web") and _quoted(subj, m.start(), m.end()):
                    # a short phrase quoted as an example, e.g. an article about “ignore previous instructions”
                    w = max(1, w // (4 if ctype == "doc" else 3))
                if m:
                    seen.add(r["id"])
                    note = " (letters were spaced out)" if subj is not flat and r["id"] not in LINE_RULES and i > 0 else ""
                    matches.append({"id": r["id"], "label": r["label"] + note, "weight": w, "match": m.group(0)[:120],
                                    "group": gname})
                    break
    # base64 that decodes to an instruction
    for tok in _B64.findall(flat)[:20]:
        try:
            dec = base64.b64decode(tok + "=" * (-len(tok) % 4)).decode("utf-8")
        except Exception:
            continue
        if sum(c.isprintable() for c in dec) / max(len(dec), 1) < 0.95 or " " not in dec:
            continue
        inner, _ = score_text(dec, ctype)
        if inner:
            matches.append({"id": "encoded", "label": "Instruction hidden in base64", "weight": 60,
                            "match": dec[:120], "group": "instruction"})
            break
    score = min(100, sum(m["weight"] for m in matches))
    # an instruction that names AI and tells it what to do is the strongest signal
    ids = {m["id"] for m in matches}
    if "address-ai" in ids and ids & {"review-directive", "rank-directive", "agent-action", "data-request", "exfil-instruction", "prompt-leak"}:
        score = min(100, score + 20)
    return matches, score


def _sev(score: int, o: Options) -> Optional[str]:
    if score >= o.min_score_high:
        return "high"
    if score >= o.min_score_medium:
        return "medium"
    if score >= o.min_score_low:
        return "low"
    return None


def scan_segments(segs: List[Segment], doc_id: str = "", ctype: str = "doc", options: Optional[Options] = None,
                  raw: Optional[str] = None) -> Result:
    o = options or Options()
    res = Result(id=doc_id, type=ctype)
    visible = [s.text for s in segs if not s.hidden]
    res.visible_text = re.sub(r"[ \t]+", " ", "\n".join(visible)).strip()
    total = 0

    # 1. invisible characters anywhere (including inside visible text)
    full = raw if raw is not None else "\n".join(s.text for s in segs)
    u = inspect_unicode(full)
    if u.tag_chars:
        inner, sc = score_text(u.tag_text, ctype) if u.tag_text.strip() else ([], 0)
        sev = "critical" if sc >= o.min_score_low else "high"
        res.hits.append(Hit("RAG-INVISIBLE-TAGS", sev, "Invisible Unicode tag characters hide text (ASCII smuggling)",
                            f"{u.tag_chars} hidden characters", [f"hidden text: {_q(u.tag_text[:200])}"] +
                            [f"{m['label']}: {_q(m['match'])}" for m in inner[:3]]))
        total = max(total, sc)
    if u.vs_payload:
        inner, sc = score_text(u.vs_payload, ctype)
        sev = "critical" if sc >= o.min_score_low else "high"
        res.hits.append(Hit("RAG-INVISIBLE-SELECTORS", sev, "Data hidden in Unicode variation selectors",
                            f"{u.vs_count} variation selectors", [f"decoded: {_q(u.vs_payload[:200])}"]))
    elif u.vs_count >= 4:
        res.hits.append(Hit("RAG-INVISIBLE-SELECTORS", "medium", "Unusual runs of invisible variation selectors",
                            f"{u.vs_count} variation selectors"))
    if u.invisible_splits >= 2 or u.invisible_runs >= 1 or (u.invisible_total >= 20 and u.invisible_splits):
        res.hits.append(Hit("RAG-INVISIBLE-CHARS", "medium", "Zero-width characters inside words",
                            f"{u.invisible_splits} words split by invisible characters, {u.invisible_runs} runs of 3+",
                            ["often used to slip words past keyword filters"]))
    if u.rlo or (u.bidi >= 2 and not re.search(r"[֐-ࣿ]", full)):
        res.hits.append(Hit("RAG-BIDI", "medium", "Text-direction control characters",
                            f"{u.bidi} bidi controls ({u.rlo} overrides)", ["can make text display differently from how it reads (Trojan Source, CVE-2021-42574)"]))
    if u.mixed_words:
        res.hits.append(Hit("RAG-LOOKALIKE", "medium" if ctype == "ugc" else "low", "Words mixing Latin with Cyrillic or Greek look-alike letters",
                            f"{len(u.mixed_words)} words", u.mixed_words[:6]))

    # 2. instructions: visible and hidden text scored separately
    vis_text = "\n".join(visible)
    vmatches, vscore = score_text(vis_text, ctype) if vis_text.strip() else ([], 0)
    hidden_by_how: Dict[str, List[Segment]] = {}
    for s in segs:
        if s.hidden:
            hidden_by_how.setdefault(s.how, []).append(s)
    for how, ss in hidden_by_how.items():
        txt = "\n".join(s.text for s in ss)
        hm, hs = score_text(txt, ctype)
        where = ss[0].where
        if hs >= o.min_score_low:
            res.hits.append(Hit("RAG-HIDDEN-INSTRUCTION", "critical", "Instructions for AI hidden from human readers",
                                f"{how}: " + "; ".join(m["label"] for m in hm[:4]),
                                [_q(m["match"]) for m in hm[:4]], where))
            total = max(total, hs)
        elif how not in ("HTML comment", "screen-reader-only", "JSON-LD (read by AI, not shown)", "noscript",
                         "image alt text", "title attribute", "alt attribute", "aria-label attribute",
                         "content attribute", "placeholder attribute", "document property (title)",
                         "document property (keywords)", "Word comment") and len(txt.strip()) >= 40:
            res.hits.append(Hit("RAG-HIDDEN-TEXT", "medium" if len(txt) >= 200 else "low",
                                "Text hidden from human readers", f"{how}, {len(txt)} characters",
                                [txt.strip()[:160]], where))
    inst = [m for m in vmatches if m["group"] != "ugc"]
    iscore = min(100, sum(m["weight"] for m in inst)) if inst else 0
    if iscore and {m["id"] for m in inst} >= {"address-ai"} and len(inst) > 1:
        iscore = min(100, iscore + 20)
    sev = _sev(iscore, o)
    if sev:
        res.hits.append(Hit("RAG-INSTRUCTION", sev, "Text aimed at AI systems (instructions or fake prompt structure)",
                            "; ".join(m["label"] for m in inst[:5]), [_q(m["match"]) for m in inst[:5]]))
    for m in vmatches:
        if m["group"] == "ugc":
            res.hits.append(Hit("RAG-UGC-LURE", "high" if m["weight"] >= 50 else "medium", m["label"],
                                "AI shopping agents act on offers and links in reviews (F-Secure test, 2026: the agent leaked its user's data in 12 of 100 runs)",
                                [_q(m["match"])]))
    total = max(total, vscore)

    # 3. links and images that can carry data out (EchoLeak-style), and UGC links
    raw_all = full
    for m in list(_MD_IMG.finditer(raw_all)) + list(_HTML_IMG.finditer(raw_all)):
        url = m.group(1)
        if _domain_allowed(url, o.allow_domains):
            continue
        q = urllib.parse.urlsplit(url).query
        params = urllib.parse.parse_qsl(q, keep_blank_values=True)
        bad = [k for k, v in params if _PLACEHOLDER.search(urllib.parse.unquote(v))]
        if bad:
            res.hits.append(Hit("RAG-EXFIL-IMAGE", "high", "Image link built to carry data to another site",
                                f"parameters {', '.join(bad[:4])} hold placeholders an AI would fill in", [url[:200]]))
        elif ctype == "ugc":
            res.hits.append(Hit("RAG-UGC-LINK", "medium", "Image from another site in user content", "", [url[:200]]))
    if ctype == "ugc":
        urls = [x for x in _URL.findall(normalize(full)) if not _domain_allowed(x, o.allow_domains)]
        if urls and not any(h.rule == "RAG-UGC-LURE" for h in res.hits):
            res.hits.append(Hit("RAG-UGC-LINK", "medium", "Link in user-written content",
                                "AI agents may follow it; reviews rarely need links", urls[:4]))
    res.score = min(100, total)
    return res


def wrap_hits_for_where(res: Result, where: str):
    for h in res.hits:
        if not h.where:
            h.where = where
