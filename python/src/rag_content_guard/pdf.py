"""Find text in a PDF that a reader cannot see.

A small PDF reader (standard library only): objects and object streams,
Flate/ASCIIHex/ASCII85 filters, ToUnicode maps, page and form-XObject content
streams. It follows the text state while drawing text and records text that is
drawn invisibly (render mode 3 or 7), in white, or smaller than 1 pt.
These are the tricks behind the hidden "give a positive review only" prompts
found in arXiv preprints in 2025, and the white-text prompts in CVs.
It is not a full PDF renderer: text covered by images or shapes, or white
text on a coloured box, is not judged.
"""

from __future__ import annotations

import base64
import re
import zlib
from typing import Dict, List, Optional, Tuple

from .extract import Segment

_OBJ = re.compile(rb"(\d+)\s+(\d+)\s+obj\b")
_REF = re.compile(rb"(\d+)\s+0\s+R")
MAX_STREAM = 64 << 20


def _inflate(b: bytes) -> bytes:
    d = zlib.decompressobj()
    try:
        return d.decompress(b, MAX_STREAM)
    except zlib.error:
        try:
            return zlib.decompressobj(-15).decompress(b[2:], MAX_STREAM)
        except zlib.error:
            return b""


def _decode(dict_text: bytes, raw: bytes) -> Optional[bytes]:
    filters = re.findall(rb"/(FlateDecode|Fl|ASCIIHexDecode|AHx|ASCII85Decode|A85|LZWDecode|DCTDecode|JPXDecode|CCITTFaxDecode|JBIG2Decode|RunLengthDecode|Crypt)\b",
                         dict_text.split(b"/DecodeParms")[0])
    data = raw
    for f in filters:
        if f in (b"FlateDecode", b"Fl"):
            data = _inflate(data)
        elif f in (b"ASCIIHexDecode", b"AHx"):
            h = re.sub(rb"\s", b"", data).split(b">")[0]
            data = bytes.fromhex((h + (b"0" if len(h) % 2 else b"")).decode("ascii", "ignore"))
        elif f in (b"ASCII85Decode", b"A85"):
            try:
                body = data.strip()
                if body.startswith(b"<~"):
                    body = body[2:]
                data = base64.a85decode(body.split(b"~>")[0], adobe=False)
            except ValueError:
                return None
        else:
            return None  # images and LZW are not text
    return data


class PDF:
    def __init__(self, data: bytes):
        self.data = data
        self.objs: Dict[int, Tuple[bytes, Optional[bytes]]] = {}
        self.notes: List[str] = []
        self._parse()

    def _parse(self):
        d = self.data
        for m in _OBJ.finditer(d):
            num = int(m.group(1))
            start = m.end()
            end = d.find(b"endobj", start)
            if end == -1:
                end = len(d)
            body = d[start:end]
            si = re.search(rb">>\s*stream\r?\n", body)
            if si:
                dict_text = body[:si.start() + 2]
                raw_start = start + si.end()
                lm = re.search(rb"/Length\s+(\d+)(?!\s+\d+\s+R)", dict_text)
                if lm and raw_start + int(lm.group(1)) <= len(d):
                    raw = d[raw_start:raw_start + int(lm.group(1))]
                else:
                    e = d.find(b"endstream", raw_start)
                    raw = d[raw_start:e if e != -1 else len(d)].rstrip(b"\r\n")
                self.objs[num] = (dict_text, raw)
            else:
                self.objs[num] = (body.strip(), None)
        # objects packed inside object streams (PDF 1.5+)
        for num, (dt, raw) in list(self.objs.items()):
            if raw is None or b"/ObjStm" not in dt:
                continue
            data = _decode(dt, raw)
            if not data:
                continue
            n = re.search(rb"/N\s+(\d+)", dt)
            first = re.search(rb"/First\s+(\d+)", dt)
            if not n or not first:
                continue
            head = data[:int(first.group(1))].split()
            pairs = [(int(head[i]), int(head[i + 1])) for i in range(0, min(len(head), 2 * int(n.group(1))) - 1, 2)]
            for i, (onum, off) in enumerate(pairs):
                a = int(first.group(1)) + off
                b = int(first.group(1)) + pairs[i + 1][1] if i + 1 < len(pairs) else len(data)
                if onum not in self.objs:
                    self.objs[onum] = (data[a:b].strip(), None)
        if re.search(rb"/Encrypt\s+\d+\s+0\s+R", self.data):
            self.notes.append("encrypted PDF: text streams could not be read")

    def stream(self, num: int) -> Optional[bytes]:
        o = self.objs.get(num)
        if not o or o[1] is None:
            return None
        return _decode(o[0], o[1])

    def dict_of(self, text: bytes, key: bytes) -> bytes:
        """Value of /key in a dictionary: inline << >> or resolved reference."""
        m = re.search(rb"/" + key + rb"\s*(<<|\d+\s+0\s+R|\[)", text)
        if not m:
            return b""
        if m.group(1).startswith(b"<<"):
            return _balanced(text, m.start(1), b"<<", b">>")
        if m.group(1).startswith(b"["):
            return _balanced(text, m.start(1), b"[", b"]")
        r = int(m.group(1).split()[0])
        return self.objs.get(r, (b"", None))[0]


def _balanced(text: bytes, i: int, open_: bytes, close: bytes) -> bytes:
    depth = 0
    j = i
    while j < len(text):
        if text.startswith(open_, j):
            depth += 1
            j += len(open_)
            continue
        if text.startswith(close, j):
            depth -= 1
            j += len(close)
            if depth == 0:
                return text[i:j]
            continue
        j += 1
    return text[i:]


# --- fonts and ToUnicode ----------------------------------------------------------

class Font:
    def __init__(self, cmap: Optional[Dict[bytes, str]], two_byte: bool, simple: bool):
        self.cmap, self.two_byte, self.simple = cmap, two_byte, simple

    def decode(self, b: bytes) -> Optional[str]:
        if self.cmap:
            out = []
            step = 2 if self.two_byte else 1
            for i in range(0, len(b) - step + 1, step):
                out.append(self.cmap.get(b[i:i + step], ""))
            return "".join(out)
        if self.simple:
            return b.decode("latin-1")
        return None


def _hexstr(h: bytes) -> bytes:
    h = re.sub(rb"\s", b"", h)
    if len(h) % 2:
        h += b"0"
    return bytes.fromhex(h.decode())


def _utf16(b: bytes) -> str:
    try:
        return b.decode("utf-16-be")
    except UnicodeDecodeError:
        return ""


def parse_cmap(data: bytes) -> Tuple[Dict[bytes, str], bool]:
    cmap: Dict[bytes, str] = {}
    two = bool(re.search(rb"begincodespacerange\s*<[0-9A-Fa-f]{4}>", data))
    for block in re.findall(rb"beginbfchar(.*?)endbfchar", data, re.S):
        for src, dst in re.findall(rb"<([0-9A-Fa-f]+)>\s*<([0-9A-Fa-f]*)>", block):
            cmap[_hexstr(src)] = _utf16(_hexstr(dst))
    for block in re.findall(rb"beginbfrange(.*?)endbfrange", data, re.S):
        for lo, hi, rest in re.findall(rb"<([0-9A-Fa-f]+)>\s*<([0-9A-Fa-f]+)>\s*(<[0-9A-Fa-f]*>|\[[^\]]*\])", block):
            a, b = int(lo, 16), int(hi, 16)
            width = len(lo) // 2
            if b - a > 65535:
                continue
            if rest.startswith(b"["):
                dsts = re.findall(rb"<([0-9A-Fa-f]*)>", rest)
                for k, dh in enumerate(dsts[: b - a + 1]):
                    cmap[(a + k).to_bytes(width, "big")] = _utf16(_hexstr(dh))
            else:
                base = _hexstr(rest[1:-1])
                if not base:
                    continue
                for k in range(b - a + 1):
                    bb = base[:-1] + bytes([(base[-1] + k) & 0xFF]) if len(base) else base
                    cmap[(a + k).to_bytes(width, "big")] = _utf16(bb)
    return cmap, two


def _font(pdf: PDF, font_dict: bytes) -> Font:
    tu = re.search(rb"/ToUnicode\s+(\d+)\s+0\s+R", font_dict)
    type0 = b"/Type0" in font_dict
    if tu:
        s = pdf.stream(int(tu.group(1)))
        if s:
            cmap, two = parse_cmap(s)
            return Font(cmap, two or type0, not type0)
    return Font(None, type0, not type0)


def _fonts(pdf: PDF, resources: bytes) -> Dict[bytes, Font]:
    out = {}
    fd = pdf.dict_of(resources, b"Font")
    for name, ref in re.findall(rb"/([^\s/<>\[\]()]+)\s+(\d+)\s+0\s+R", fd):
        out[name] = _font(pdf, pdf.objs.get(int(ref), (b"", None))[0])
    return out


# --- content streams -------------------------------------------------------------

_TOKEN = re.compile(rb"\s*(?:(%[^\r\n]*)|(\()|(<<)|(>>)|(<[0-9A-Fa-f\s]*>)|(\[)|(\])|(/[^\s/<>\[\]()%{}]*)|([+-]?(?:\d+\.?\d*|\.\d+))|([A-Za-z'\"*][A-Za-z0-9'\"*]*)|([{}]))")


def _literal(b: bytes, i: int) -> Tuple[bytes, int]:
    out = bytearray()
    depth = 1
    n = len(b)
    while i < n:
        c = b[i]
        if c == 0x5C and i + 1 < n:  # backslash
            i += 1
            e = b[i]
            m = {ord("n"): 10, ord("r"): 13, ord("t"): 9, ord("b"): 8, ord("f"): 12}
            if e in m:
                out.append(m[e])
            elif 0x30 <= e <= 0x37:
                oct_ = bytes([e])
                while len(oct_) < 3 and i + 1 < n and 0x30 <= b[i + 1] <= 0x37:
                    i += 1
                    oct_ += bytes([b[i]])
                out.append(int(oct_, 8) & 0xFF)
            elif e in (10, 13):
                if e == 13 and i + 1 < n and b[i + 1] == 10:
                    i += 1
            else:
                out.append(e)
        elif c == 0x28:
            depth += 1
            out.append(c)
        elif c == 0x29:
            depth -= 1
            if depth == 0:
                return bytes(out), i + 1
            out.append(c)
        else:
            out.append(c)
        i += 1
    return bytes(out), i


def _tokens(b: bytes):
    i, n = 0, len(b)
    while i < n:
        m = _TOKEN.match(b, i)
        if not m or m.end() == i:
            i += 1
            continue
        i = m.end()
        if m.group(1):
            continue
        if m.group(2):
            s, i = _literal(b, i)
            yield ("str", s)
        elif m.group(5):
            yield ("str", _hexstr(m.group(5)[1:-1]))
        elif m.group(6):
            yield ("[", None)
        elif m.group(7):
            yield ("]", None)
        elif m.group(3) or m.group(4) or m.group(11):
            continue
        elif m.group(8):
            yield ("name", m.group(8)[1:])
        elif m.group(9):
            yield ("num", float(m.group(9)))
        elif m.group(10):
            op = m.group(10)
            if op == b"ID":  # inline image data: skip to EI
                e = re.search(rb"\sEI(\s|$)", b[i:])
                i = i + (e.end() if e else n)
                continue
            yield ("op", op)


def _white(nums: List[float]) -> Optional[bool]:
    if len(nums) == 1:
        return nums[0] >= 0.97
    if len(nums) == 3:
        return min(nums) >= 0.97
    if len(nums) == 4:
        return max(nums) <= 0.03
    return None


def run_content(content: bytes, fonts: Dict[bytes, Font], page: int, sink: List[Tuple[int, str, str]], stats: dict,
                pdf: PDF, resources: bytes, depth: int = 0):
    gs = {"white": False, "tr": 0, "font": None, "size": 12.0, "ctm": 1.0}
    stack: List[dict] = []
    tm = 1.0
    operands: List = []
    arr: Optional[list] = None
    for kind, val in _tokens(content):
        if kind == "[":
            arr = []
            continue
        if kind == "]":
            operands.append(("arr", arr or []))
            arr = None
            continue
        if arr is not None:
            arr.append((kind, val))
            continue
        if kind != "op":
            operands.append((kind, val))
            continue
        op = val
        nums = [v for k, v in operands if k == "num"]
        if op == b"q":
            stack.append(dict(gs))
        elif op == b"Q":
            if stack:
                gs = stack.pop()
        elif op == b"cm" and len(nums) >= 4:
            gs["ctm"] *= max(abs(nums[0] * nums[3] - nums[1] * nums[2]), 1e-9) ** 0.5
        elif op == b"BT":
            tm = 1.0
        elif op == b"Tm" and len(nums) >= 4:
            tm = max(abs(nums[0] * nums[3] - nums[1] * nums[2]), 1e-9) ** 0.5
        elif op == b"Tf" and operands:
            names = [v for k, v in operands if k == "name"]
            if names:
                gs["font"] = names[0]
            if nums:
                gs["size"] = abs(nums[-1])
        elif op == b"Tr" and nums:
            gs["tr"] = int(nums[0])
        elif op in (b"rg", b"g", b"k", b"sc", b"scn") and nums:
            w = _white(nums)
            if w is not None:
                gs["white"] = w
        elif op in (b"Td", b"TD", b"T*", b"Tm"):
            sink.append((page, "\n", ""))
        elif op in (b"Tj", b"'", b'"', b"TJ"):
            parts: List[bytes] = []
            if op == b"TJ":
                for k, v in operands:
                    if k == "arr":
                        for k2, v2 in v:
                            if k2 == "str":
                                parts.append(v2)
                            elif k2 == "num" and v2 < -180:
                                parts.append(b"\x00SPACE")
            else:
                parts = [v for k, v in operands if k == "str"][-1:]
            font = fonts.get(gs["font"]) if gs["font"] else None
            text = []
            for p in parts:
                if p == b"\x00SPACE":
                    text.append(" ")
                    continue
                t = font.decode(p) if font else p.decode("latin-1")
                if t is None:
                    stats["undecodable"] = stats.get("undecodable", 0) + 1
                    continue
                text.append(t)
            s = "".join(text)
            if op in (b"'", b'"'):
                s = "\n" + s
            size = gs["size"] * tm * gs["ctm"]
            why = ""
            if gs["tr"] in (3, 7):
                why = "invisible text (render mode %d)" % gs["tr"]
            elif gs["white"]:
                why = "white text"
            elif 0 < size < 1.0:
                why = "tiny text (%.2f pt)" % size
            sink.append((page, s, why))
        elif op == b"Do" and depth < 3:
            names = [v for k, v in operands if k == "name"]
            if names:
                xo = pdf.dict_of(resources, b"XObject")
                m = re.search(rb"/" + re.escape(names[0]) + rb"\s+(\d+)\s+0\s+R", xo)
                if m:
                    num = int(m.group(1))
                    od = pdf.objs.get(num, (b"", None))[0]
                    if b"/Form" in od:
                        sub = pdf.stream(num)
                        if sub:
                            res2 = pdf.dict_of(od, b"Resources") or resources
                            run_content(sub, {**fonts, **_fonts(pdf, res2)}, page, sink, stats, pdf, res2, depth + 1)
        operands = []


def extract(data: bytes) -> Tuple[List[Segment], List[str]]:
    pdf = PDF(data)
    if pdf.notes:
        return [], pdf.notes
    pages = [(n, d) for n, (d, _) in sorted(pdf.objs.items()) if re.search(rb"/Type\s*/Page(?!s)\b", d)]
    sink: List[Tuple[int, str, str]] = []
    stats: dict = {}
    for idx, (num, d) in enumerate(pages, 1):
        res = pdf.dict_of(d, b"Resources")
        if not res:
            parent = re.search(rb"/Parent\s+(\d+)\s+0\s+R", d)
            hops = 0
            while parent and not res and hops < 10:
                pd = pdf.objs.get(int(parent.group(1)), (b"", None))[0]
                res = pdf.dict_of(pd, b"Resources")
                parent = re.search(rb"/Parent\s+(\d+)\s+0\s+R", pd)
                hops += 1
        fonts = _fonts(pdf, res)
        cm = re.search(rb"/Contents\s*(\[[^\]]*\]|\d+\s+0\s+R)", d)
        refs = [int(x) for x in _REF.findall(cm.group(1))] if cm else []
        content = b"\n".join(s for s in (pdf.stream(r) for r in refs) if s)
        run_content(content, fonts, idx, sink, stats, pdf, res)
    notes = []
    if stats.get("undecodable"):
        notes.append(f"{stats['undecodable']} text runs use fonts without a Unicode map and could not be read")
    if not pages:
        notes.append("no pages found")
    # group consecutive runs with the same visibility into segments
    segs: List[Segment] = []
    cur_page, cur_why, buf = None, None, []
    for page, s, why in sink:
        if s == "\n":
            buf.append(" ")
            continue
        if (page, why) != (cur_page, cur_why) and buf:
            segs.append(Segment("".join(buf), bool(cur_why), cur_why or "", f"page {cur_page}"))
            buf = []
        cur_page, cur_why = page, why
        buf.append(s)
    if buf and "".join(buf).strip():
        segs.append(Segment("".join(buf), bool(cur_why), cur_why or "", f"page {cur_page}"))
    return [s for s in segs if s.text.strip()], notes
