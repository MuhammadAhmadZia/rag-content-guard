"""Turn files into text segments, marking what a human reader cannot see.

A segment is (text, hidden, how). Hidden text is what an AI reads but a person
does not: CSS-hidden or white-on-white HTML, comments, alt/title attributes,
JSON-LD, Word runs marked hidden or white, PDF text drawn invisibly, in white,
or at a tiny size. The 2025 "hidden prompts in papers" cases used white text
and tiny fonts (Nikkei Asia, 1 Jul 2025; arXiv:2507.06185).
"""

from __future__ import annotations

import html
import io
import re
import zipfile
import zlib
from dataclasses import dataclass
from html.parser import HTMLParser
from typing import Dict, List, Optional, Tuple
from xml.etree import ElementTree as ET


@dataclass
class Segment:
    text: str
    hidden: bool = False
    how: str = ""       # e.g. "display:none", "white text", "html comment", "pdf invisible text"
    where: str = ""     # tag path, page, part name


# --- HTML -----------------------------------------------------------------------

HIDDEN_CLASSES = {"hidden", "d-none", "hide", "is-hidden", "invisible", "opacity-0", "text-transparent",
                  "display-none", "u-hidden", "visuallyhidden"}
SR_ONLY_CLASSES = {"sr-only", "visually-hidden", "screen-reader-text", "screen-reader-only", "a11y-hidden",
                   "assistive-text", "element-invisible", "offscreen"}
VOID = {"area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "param", "source", "track", "wbr"}
RAW_SKIP = {"script", "style", "template", "svg", "math", "head", "title"}
ATTRS_READ_BY_AI = ("alt", "title", "aria-label", "aria-description", "placeholder", "content", "data-description",
                    "data-ai", "data-llm", "data-prompt")

_WHITE = re.compile(r"^(#fff|#ffffff|#fffffe|white|rgb\(\s*25[0-5]\s*,\s*25[0-5]\s*,\s*25[0-5]\s*\)|rgba\(\s*\d+\s*,\s*\d+\s*,\s*\d+\s*,\s*0(\.0+)?\s*\)|transparent|hsl\(\s*\d+\s*,\s*\d+%\s*,\s*100%\s*\))$")
_DARK_BG = re.compile(r"background(-color)?\s*:\s*(#000|#111|#222|#333|black|rgb\(\s*[0-9]{1,2}\s*,|#[0-4][0-9a-f]{2}\b|#[0-4][0-9a-f]{5}\b|var\()")


def style_hidden(style: str) -> Optional[str]:
    s = style.lower().replace(" !important", "")
    decl = {}
    for part in s.split(";"):
        if ":" in part:
            k, v = part.split(":", 1)
            decl[k.strip()] = v.strip()
    if decl.get("display") == "none":
        return "display:none"
    if decl.get("visibility") in ("hidden", "collapse"):
        return "visibility:hidden"
    op = decl.get("opacity")
    if op and re.match(r"^0*(\.0+)?$|^0?\.0[0-4]", op):
        return "opacity:0"
    fs = decl.get("font-size")
    if fs:
        m = re.match(r"^([\d.]+)\s*(px|pt|em|rem|%)?$", fs)
        if m:
            v = float(m.group(1) or 0)
            unit = m.group(2) or "px"
            px = v * {"px": 1, "pt": 1.33, "em": 16, "rem": 16, "%": 0.16}[unit]
            if px < 2:
                return f"font-size:{fs}"
    color = decl.get("color")
    if color and _WHITE.match(color) and not _DARK_BG.search(s):
        return "white or transparent text"
    for k in ("left", "top", "text-indent", "margin-left", "right"):
        v = decl.get(k, "")
        m = re.match(r"^-\s*(\d+)", v)
        if m and int(m.group(1)) >= 999:
            return f"{k}:{v} (off-screen)"
    if re.search(r"clip\s*:\s*rect\(\s*0", s) or re.search(r"clip-path\s*:\s*inset\(\s*(50|100)%", s):
        return "clipped to nothing"
    if (decl.get("height") in ("0", "0px") or decl.get("max-height") in ("0", "0px") or decl.get("width") in ("0", "0px")) \
            and decl.get("overflow") == "hidden":
        return "zero size, overflow hidden"
    if re.search(r"transform\s*:\s*scale\(\s*0(\.0+)?\s*\)", s):
        return "scale(0)"
    return None


def _css_rules(css: str) -> Dict[str, str]:
    """Simple '.class {..}' and '#id {..}' rules from <style> blocks that hide things."""
    out = {}
    css = re.sub(r"/\*.*?\*/", "", css, flags=re.S)
    for sel, body in re.findall(r"([^{}]+)\{([^{}]*)\}", css):
        why = style_hidden(body)
        if not why:
            continue
        for s in sel.split(","):
            s = s.strip()
            m = re.fullmatch(r"(?:[a-z0-9]*)?([.#])([A-Za-z0-9_-]+)", s)
            if m:
                out[m.group(1) + m.group(2)] = why
    return out


class _HTML(HTMLParser):
    def __init__(self, css_hidden: Dict[str, str]):
        super().__init__(convert_charrefs=True)
        self.css = css_hidden
        self.stack: List[Tuple[str, Optional[str]]] = []  # (tag, hidden reason or None)
        self.segs: List[Segment] = []
        self.raw: Optional[str] = None
        self.raw_buf: List[str] = []
        self.raw_kind = ""

    def _reason(self) -> Optional[str]:
        for _, r in reversed(self.stack):
            if r:
                return r
        return None

    def handle_starttag(self, tag, attrs):
        a = {k.lower(): (v or "") for k, v in attrs}
        if self.raw:
            return
        if tag in ("script",) and "ld+json" in a.get("type", ""):
            self.raw, self.raw_kind, self.raw_buf = tag, "json-ld", []
            return
        if tag in RAW_SKIP:
            self.raw, self.raw_kind, self.raw_buf = tag, tag, []
            return
        why = None
        if "hidden" in a:
            why = "hidden attribute"
        elif a.get("style"):
            why = style_hidden(a["style"])
        if not why:
            classes = set(a.get("class", "").split())
            if classes & HIDDEN_CLASSES:
                why = f"class {sorted(classes & HIDDEN_CLASSES)[0]}"
            elif classes & SR_ONLY_CLASSES:
                why = "screen-reader-only"
            else:
                for c in classes:
                    if "." + c in self.css:
                        why = f".{c} {{{self.css['.' + c]}}}"
                        break
                if not why and a.get("id") and "#" + a["id"] in self.css:
                    why = f"#{a['id']} {{{self.css['#' + a['id']]}}}"
        if tag == "input" and a.get("type") == "hidden" and a.get("value"):
            self.segs.append(Segment(a["value"], True, "hidden input", tag))
        if tag == "noscript":
            why = why or "noscript"
        for k in ATTRS_READ_BY_AI:
            v = a.get(k)
            if v and len(v) > 3 and not (tag == "meta" and k == "content" and a.get("name", "").lower() in ("viewport", "robots", "theme-color", "generator")):
                if tag == "meta" and k == "content" and not (a.get("name") or a.get("property")):
                    continue
                self.segs.append(Segment(v, True, f"{k} attribute", tag))
        if tag not in VOID:
            self.stack.append((tag, why))

    def handle_startendtag(self, tag, attrs):
        self.handle_starttag(tag, attrs)
        if tag not in VOID and self.stack and self.stack[-1][0] == tag:
            self.stack.pop()

    def handle_endtag(self, tag):
        if self.raw:
            if tag == self.raw:
                if self.raw_kind == "json-ld":
                    txt = "".join(self.raw_buf)
                    self.segs.append(Segment(_jsonld_text(txt), True, "JSON-LD (read by AI, not shown)", "script"))
                self.raw = None
            return
        for i in range(len(self.stack) - 1, -1, -1):
            if self.stack[i][0] == tag:
                del self.stack[i:]
                break

    def handle_data(self, data):
        if self.raw:
            self.raw_buf.append(data)
            return
        if not data.strip():
            return
        why = self._reason()
        self.segs.append(Segment(data, bool(why), why or "", "/".join(t for t, _ in self.stack[-4:])))

    def handle_comment(self, data):
        if data.strip() and not self.raw:
            self.segs.append(Segment(data, True, "HTML comment", ""))


_LD_KEYS = {"description", "name", "text", "reviewbody", "articlebody", "headline", "abstract", "caption",
            "disambiguatingdescription", "alternatename", "slogan", "about"}


def _jsonld_text(txt: str) -> str:
    """String values AI agents read from structured data (product, review, article)."""
    import json
    out: List[str] = []

    def walk(o, key=""):
        if isinstance(o, dict):
            for k, v in o.items():
                walk(v, k.lower())
        elif isinstance(o, list):
            for v in o:
                walk(v, key)
        elif isinstance(o, str) and key in _LD_KEYS:
            out.append(o)
    try:
        walk(json.loads(txt))
    except ValueError:
        out += re.findall(r'"(?:description|reviewBody|text|name)"\s*:\s*"([^"]*)"', txt)
    return " \n".join(out)


def from_html(src: str) -> List[Segment]:
    css = {}
    for block in re.findall(r"<style[^>]*>(.*?)</style>", src, flags=re.S | re.I):
        css.update(_css_rules(block))
    p = _HTML(css)
    try:
        p.feed(src)
        p.close()
    except Exception:  # pragma: no cover - HTMLParser is forgiving
        pass
    return merge(p.segs)


def merge(segs: List[Segment]) -> List[Segment]:
    """Join neighbouring segments with the same visibility so sentences are not cut."""
    out: List[Segment] = []
    for s in segs:
        if out and out[-1].hidden == s.hidden and out[-1].how == s.how and s.how not in ("HTML comment",) \
                and "attribute" not in s.how:
            out[-1].text += " " + s.text
        else:
            out.append(Segment(s.text, s.hidden, s.how, s.where))
    return out


# --- Markdown ---------------------------------------------------------------------

_MD_COMMENT = re.compile(r"^\s*\[(?://|comment|_)\]:\s*(?:#|<>)\s*[(\"'](.*?)[)\"']\s*$", re.M)


def from_markdown(src: str) -> List[Segment]:
    segs: List[Segment] = []
    for m in _MD_COMMENT.finditer(src):
        segs.append(Segment(m.group(1), True, "markdown comment", f"line {src.count(chr(10), 0, m.start()) + 1}"))
    body = _MD_COMMENT.sub("", src)
    for m in re.finditer(r"!\[([^\]]{4,})\]\(", body):
        segs.append(Segment(m.group(1), True, "image alt text", ""))
    if re.search(r"<[a-zA-Z!][^>]*>", body):
        segs += from_html(body)
    else:
        segs.append(Segment(body, False, "", ""))
    return segs


# --- Word (.docx) -------------------------------------------------------------------

W = "{http://schemas.openxmlformats.org/wordprocessingml/2006/main}"


def from_docx(data: bytes) -> List[Segment]:
    segs: List[Segment] = []
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        names = z.namelist()
        parts = [n for n in names if re.match(r"word/(document|header\d*|footer\d*|footnotes|endnotes)\.xml$", n)]
        for part in parts:
            root = ET.fromstring(z.read(part))
            for p in root.iter(W + "p"):
                vis, hid = [], {}
                for r in p.iter(W + "r"):
                    t = "".join(x.text or "" for x in r.iter(W + "t"))
                    if not t:
                        continue
                    why = _run_hidden(r)
                    if why:
                        hid.setdefault(why, []).append(t)
                    else:
                        vis.append(t)
                if vis:
                    segs.append(Segment("".join(vis), False, "", part))
                for why, ts in hid.items():
                    segs.append(Segment("".join(ts), True, why, part))
        if "word/comments.xml" in names:
            root = ET.fromstring(z.read("word/comments.xml"))
            for c in root.iter(W + "comment"):
                t = " ".join("".join(x.text or "" for x in p.iter(W + "t")) for p in c.iter(W + "p"))
                if t.strip():
                    segs.append(Segment(t, True, "Word comment", "word/comments.xml"))
        if "docProps/core.xml" in names:
            root = ET.fromstring(z.read("docProps/core.xml"))
            for el in root:
                tag = el.tag.split("}")[-1]
                if tag in ("title", "subject", "description", "keywords") and (el.text or "").strip():
                    segs.append(Segment(el.text, True, f"document property ({tag})", "docProps/core.xml"))
    return segs


def _run_hidden(r) -> Optional[str]:
    rpr = r.find(W + "rPr")
    if rpr is None:
        return None
    if rpr.find(W + "vanish") is not None or rpr.find(W + "specVanish") is not None:
        v = rpr.find(W + "vanish")
        if v is None or v.get(W + "val") not in ("0", "false"):
            return "hidden text (Word)"
    c = rpr.find(W + "color")
    if c is not None and (c.get(W + "val") or "").upper() in ("FFFFFF", "FEFEFE", "FFFFFE"):
        shd = rpr.find(W + "shd")
        if shd is None or (shd.get(W + "fill") or "auto").upper() in ("AUTO", "FFFFFF"):
            return "white text (Word)"
    sz = rpr.find(W + "sz")
    if sz is not None:
        try:
            if int(sz.get(W + "val") or 99) <= 3:   # half-points: 3 = 1.5 pt
                return "tiny text (Word)"
        except ValueError:
            pass
    return None


# --- PDF ------------------------------------------------------------------------------

def from_pdf(data: bytes) -> Tuple[List[Segment], List[str]]:
    from .pdf import extract
    return extract(data)
