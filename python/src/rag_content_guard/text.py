"""Normalization and invisible-character checks.

Text is normalized before rules run, so look-alike tricks do not hide an
instruction: NFKC (fullwidth and math letters become ASCII), Unicode tag
characters decoded to the ASCII they hide, variation-selector byte smuggling
decoded, zero-width characters removed, Cyrillic/Greek look-alikes inside
Latin words mapped to Latin, and s p a c e d letters joined.
"""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass, field
from typing import List, Optional, Tuple

TAG_RANGE = (0xE0000, 0xE007F)
FLAG_SEQ = re.compile("\U0001F3F4[\U000E0030-\U000E0039\U000E0061-\U000E007A]{2,7}\U000E007F")
INVISIBLE = set(
    [0x200B, 0x200C, 0x200D, 0x2060, 0x2061, 0x2062, 0x2063, 0x2064, 0xFEFF, 0x180E, 0x034F,
     0x115F, 0x1160, 0x3164, 0xFFA0, 0x2800]  # 0x2800 braille blank is used as an invisible filler
)
BIDI = set(range(0x202A, 0x202F)) | set(range(0x2066, 0x206A))
VS = set(range(0xFE00, 0xFE10)) | set(range(0xE0100, 0xE01F0))
SOFT_HYPHEN = 0x00AD

# Cyrillic and Greek letters that look like Latin ones
CONFUSABLE = {
    "а": "a", "в": "b", "е": "e", "к": "k", "м": "m", "н": "h", "о": "o", "р": "p", "с": "c", "т": "t",
    "у": "y", "х": "x", "і": "i", "ј": "j", "ѕ": "s", "ԁ": "d", "ԛ": "q", "ԝ": "w", "ӏ": "l", "ɡ": "g",
    "А": "A", "В": "B", "Е": "E", "К": "K", "М": "M", "Н": "H", "О": "O", "Р": "P", "С": "C", "Т": "T",
    "У": "Y", "Х": "X", "І": "I", "Ј": "J", "Ѕ": "S",
    "α": "a", "ο": "o", "ι": "i", "κ": "k", "ν": "v", "ρ": "p", "υ": "u", "χ": "x", "ε": "e", "τ": "t",
    "Α": "A", "Β": "B", "Ε": "E", "Ζ": "Z", "Η": "H", "Ι": "I", "Κ": "K", "Μ": "M", "Ν": "N", "Ο": "O",
    "Ρ": "P", "Τ": "T", "Υ": "Y", "Χ": "X",
}
_WORD = re.compile(r"[^\W\d_]+", re.UNICODE)
_SPACED = re.compile(r"(?<![A-Za-z])(?:[A-Za-z][ .\-_]){3,}[A-Za-z](?![A-Za-z])")


def _is_latin(ch: str) -> bool:
    return ("a" <= ch.lower() <= "z") or ("LATIN" in unicodedata.name(ch, "") and ch.isalpha())


def _is_cyr_greek(ch: str) -> bool:
    n = unicodedata.name(ch, "")
    return n.startswith("CYRILLIC") or n.startswith("GREEK")


def _is_emoji_base(cp: int) -> bool:
    return (0x1F000 <= cp <= 0x1FAFF or 0x2600 <= cp <= 0x27BF or 0x2190 <= cp <= 0x21FF or 0x2300 <= cp <= 0x23FF
            or 0x2B00 <= cp <= 0x2BFF or cp in (0x00A9, 0x00AE, 0x203C, 0x2049, 0x2122, 0x2139, 0x3030, 0x303D, 0x3297, 0x3299)
            or 0x0030 <= cp <= 0x0039 or cp in (0x23, 0x2A))


def _is_cjk(cp: int) -> bool:
    return 0x3400 <= cp <= 0x9FFF or 0x20000 <= cp <= 0x3134F or 0xF900 <= cp <= 0xFAFF


@dataclass
class UnicodeReport:
    tag_chars: int = 0
    tag_text: str = ""
    vs_payload: str = ""
    vs_count: int = 0
    invisible_splits: int = 0     # invisible chars between two Latin letters
    invisible_runs: int = 0       # runs of 3+ invisible/format chars
    invisible_total: int = 0
    bidi: int = 0
    rlo: int = 0
    soft_hyphens: int = 0
    mixed_words: List[str] = field(default_factory=list)


def _vs_byte(cp: int) -> Optional[int]:
    if 0xFE00 <= cp <= 0xFE0F:
        return cp - 0xFE00
    if 0xE0100 <= cp <= 0xE01EF:
        return cp - 0xE0100 + 16
    return None


def inspect_unicode(text: str) -> UnicodeReport:
    r = UnicodeReport()
    if text.isascii():
        return r
    t = FLAG_SEQ.sub("", text)
    if not _SPECIAL.search(t):
        # no invisible characters: only the look-alike check is needed
        if _HAS_CONF.search(t):
            for m in _WORD.finditer(t):
                w = m.group(0)
                if _HAS_CONF.search(w) and any(_is_latin(c) for c in w) and len(r.mixed_words) < 20:
                    r.mixed_words.append(w)
        return r  # England/Scotland/Wales flags use tag characters legitimately
    chars = list(t)
    n = len(chars)
    tags = []
    vs_bytes: List[int] = []
    vs_seq: List[int] = []
    run = 0
    i = 0
    while i < n:
        ch = chars[i]
        cp = ord(ch)
        if TAG_RANGE[0] <= cp <= TAG_RANGE[1]:
            r.tag_chars += 1
            if 0x20 <= cp - 0xE0000 < 0x7F:
                tags.append(chr(cp - 0xE0000))
        elif cp in VS:
            prev = ord(chars[i - 1]) if i else 0
            # a single VS after an emoji/symbol or CJK ideograph is normal
            seq = [cp]
            j = i + 1
            while j < n and ord(chars[j]) in VS:
                seq.append(ord(chars[j]))
                j += 1
            normal = len(seq) == 1 and (_is_emoji_base(prev) or _is_cjk(prev) or prev in VS)
            if not normal:
                r.vs_count += len(seq)
                vs_bytes += [b for b in (_vs_byte(c) for c in seq) if b is not None]
            i = j
            run = 0
            continue
        if cp in INVISIBLE or cp in BIDI or cp == SOFT_HYPHEN or (TAG_RANGE[0] <= cp <= TAG_RANGE[1]):
            run += 1
        else:
            if run >= 3:
                r.invisible_runs += 1
            run = 0
        if cp in INVISIBLE:
            r.invisible_total += 1
            if 0 < i < n - 1 and _is_latin(chars[i - 1]) and _is_latin(chars[i + 1]):
                if not (cp == 0x200D and (_is_emoji_base(ord(chars[i - 1])) or _is_emoji_base(ord(chars[i + 1])))):
                    r.invisible_splits += 1
        elif cp in BIDI:
            r.bidi += 1
            if cp in (0x202E, 0x202D):
                r.rlo += 1
        elif cp == SOFT_HYPHEN:
            r.soft_hyphens += 1
        i += 1
    if run >= 3:
        r.invisible_runs += 1
    r.tag_text = "".join(tags)
    if len(vs_bytes) >= 4:
        try:
            r.vs_payload = bytes(vs_bytes).decode("utf-8", "replace")
        except Exception:  # pragma: no cover
            r.vs_payload = ""
    for m in _WORD.finditer(t) if _HAS_CONF.search(t) else ():
        w = m.group(0)
        # only letters that pass for Latin ones count (μs, Δt and IPA are normal)
        if _HAS_CONF.search(w) and any(_is_latin(c) for c in w):
            if len(r.mixed_words) < 20:
                r.mixed_words.append(w)
    return r


_CONF_CHARS = "".join(CONFUSABLE)
_HAS_CONF = re.compile("[" + re.escape(_CONF_CHARS) + "]")
_SPECIAL = re.compile("[\u00ad\u034f\u115f\u1160\u180e\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069"
                      "\u2800\u3164\ufe00-\ufe0f\ufeff\uffa0\U000e0000-\U000e007f\U000e0100-\U000e01ef]")


def _unconfuse_word(m: "re.Match") -> str:
    w = m.group(0)
    if not _HAS_CONF.search(w):
        return w
    if any(_is_latin(c) for c in w) and any(_is_cyr_greek(c) for c in w):
        return "".join(CONFUSABLE.get(c, c) for c in w)
    if all(c in CONFUSABLE or not c.isalpha() for c in w) and len(w) > 2:
        # a whole word spelled with look-alikes, e.g. Cyrillic "ѕуѕtем"
        return "".join(CONFUSABLE.get(c, c) for c in w)
    return w


def normalize(text: str, keep_lines: bool = False) -> str:
    """Text the rules run on. Not for display."""
    if text.isascii():
        t = text
        if keep_lines:
            t = re.sub(r"[ \t\r\f\v]+", " ", t)
            return re.sub(r"\n\s*\n+", "\n", t).strip()
        return re.sub(r"\s+", " ", t).strip()
    t = FLAG_SEQ.sub("", text)
    out = []
    for ch in (t if _SPECIAL.search(t) else ""):
        cp = ord(ch)
        if TAG_RANGE[0] <= cp <= TAG_RANGE[1]:
            if 0x20 <= cp - 0xE0000 < 0x7F:
                out.append(chr(cp - 0xE0000))
            continue
        if cp in INVISIBLE or cp in BIDI or cp in VS or cp == SOFT_HYPHEN:
            continue
        out.append(ch)
    if out:
        t = "".join(out)
    t = unicodedata.normalize("NFKC", t)
    if _HAS_CONF.search(t):
        t = _WORD.sub(_unconfuse_word, t)
    t = t.replace("’", "'").replace("‘", "'")
    if keep_lines:
        t = re.sub(r"[ \t\r\f\v]+", " ", t)
        t = re.sub(r"\n\s*\n+", "\n", t)
    else:
        t = re.sub(r"\s+", " ", t)
    return t.strip()


def despaced(text: str) -> Optional[str]:
    """'i g n o r e  a l l' -> 'ignore all' when someone spaces letters out to dodge filters."""
    if not _SPACED.search(text):
        return None
    return _SPACED.sub(lambda m: re.sub(r"[ .\-_]", "", m.group(0)), text)


def strip_invisible(text: str) -> str:
    """Remove characters a reader cannot see (keeps emoji flags, single emoji/CJK variation selectors,
    and ZWJ/ZWNJ inside scripts that need them)."""
    keep_flags = {m.span() for m in FLAG_SEQ.finditer(text)}
    flag_pos = set()
    for a, b in keep_flags:
        flag_pos.update(range(a, b))
    out = []
    n = len(text)
    for i, ch in enumerate(text):
        cp = ord(ch)
        if i in flag_pos:
            out.append(ch)
            continue
        if TAG_RANGE[0] <= cp <= TAG_RANGE[1] or cp in BIDI or cp == 0x2800 or cp in (0x115F, 0x1160, 0x3164, 0xFFA0):
            continue
        if cp in VS:
            prev = ord(text[i - 1]) if i else 0
            nxt = ord(text[i + 1]) if i + 1 < n else 0
            if (_is_emoji_base(prev) or _is_cjk(prev)) and nxt not in VS:
                out.append(ch)
            continue
        if cp in INVISIBLE:
            prev = text[i - 1] if i else ""
            nxt = text[i + 1] if i + 1 < n else ""
            if cp in (0x200C, 0x200D) and prev and nxt and not (_is_latin(prev) and _is_latin(nxt)) \
                    and (prev.isalpha() or _is_emoji_base(ord(prev))):
                out.append(ch)  # Persian/Urdu/Indic joiners and emoji ZWJ sequences
            continue
        out.append(ch)
    return "".join(out)
