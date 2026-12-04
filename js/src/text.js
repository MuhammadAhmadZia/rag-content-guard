// Normalization and invisible-character checks (mirror of the Python package's text.py).

const FLAG_SEQ = /\u{1F3F4}[\u{E0030}-\u{E0039}\u{E0061}-\u{E007A}]{2,7}\u{E007F}/gu;
const INVISIBLE = new Set([0x200B, 0x200C, 0x200D, 0x2060, 0x2061, 0x2062, 0x2063, 0x2064, 0xFEFF, 0x180E, 0x034F,
  0x115F, 0x1160, 0x3164, 0xFFA0, 0x2800]);
const isBidi = (cp) => (cp >= 0x202A && cp <= 0x202E) || (cp >= 0x2066 && cp <= 0x2069);
const isVS = (cp) => (cp >= 0xFE00 && cp <= 0xFE0F) || (cp >= 0xE0100 && cp <= 0xE01EF);
const isTag = (cp) => cp >= 0xE0000 && cp <= 0xE007F;
const SOFT_HYPHEN = 0x00AD;

export const CONFUSABLE = {
  'а': 'a', 'в': 'b', 'е': 'e', 'к': 'k', 'м': 'm', 'н': 'h', 'о': 'o', 'р': 'p', 'с': 'c', 'т': 't',
  'у': 'y', 'х': 'x', 'і': 'i', 'ј': 'j', 'ѕ': 's', 'ԁ': 'd', 'ԛ': 'q', 'ԝ': 'w', 'ӏ': 'l', 'ɡ': 'g',
  'А': 'A', 'В': 'B', 'Е': 'E', 'К': 'K', 'М': 'M', 'Н': 'H', 'О': 'O', 'Р': 'P', 'С': 'C', 'Т': 'T',
  'У': 'Y', 'Х': 'X', 'І': 'I', 'Ј': 'J', 'Ѕ': 'S',
  'α': 'a', 'ο': 'o', 'ι': 'i', 'κ': 'k', 'ν': 'v', 'ρ': 'p', 'υ': 'u', 'χ': 'x', 'ε': 'e', 'τ': 't',
  'Α': 'A', 'Β': 'B', 'Ε': 'E', 'Ζ': 'Z', 'Η': 'H', 'Ι': 'I', 'Κ': 'K', 'Μ': 'M', 'Ν': 'N', 'Ο': 'O',
  'Ρ': 'P', 'Τ': 'T', 'Υ': 'Y', 'Χ': 'X',
};
const CONF_RE = new RegExp('[' + Object.keys(CONFUSABLE).join('') + ']', 'u');
const WORD = /\p{L}+/gu;
const SPECIAL = /[­͏ᅟᅠ᠎​-‏‪-‮⁠-⁤⁦-⁩⠀ㅤ︀-️﻿ﾠ\u{E0000}-\u{E007F}\u{E0100}-\u{E01EF}]/u;
const SPACED = /(?<![A-Za-z])(?:[A-Za-z][ .\-_]){3,}[A-Za-z](?![A-Za-z])/g;
const ASCII = /^[\x00-\x7F]*$/;

const isLatin = (ch) => /\p{Script=Latin}/u.test(ch) && /\p{L}/u.test(ch);
const isCyrGreek = (ch) => /\p{Script=Cyrillic}|\p{Script=Greek}/u.test(ch);
function isEmojiBase(cp) {
  return (cp >= 0x1F000 && cp <= 0x1FAFF) || (cp >= 0x2600 && cp <= 0x27BF) || (cp >= 0x2190 && cp <= 0x21FF) ||
    (cp >= 0x2300 && cp <= 0x23FF) || (cp >= 0x2B00 && cp <= 0x2BFF) ||
    [0x00A9, 0x00AE, 0x203C, 0x2049, 0x2122, 0x2139, 0x3030, 0x303D, 0x3297, 0x3299, 0x23, 0x2A].includes(cp) ||
    (cp >= 0x30 && cp <= 0x39);
}
const isCJK = (cp) => (cp >= 0x3400 && cp <= 0x9FFF) || (cp >= 0x20000 && cp <= 0x3134F) || (cp >= 0xF900 && cp <= 0xFAFF);
const vsByte = (cp) => (cp >= 0xFE00 && cp <= 0xFE0F ? cp - 0xFE00 : cp >= 0xE0100 && cp <= 0xE01EF ? cp - 0xE0100 + 16 : null);

export function inspectUnicode(text) {
  const r = { tagChars: 0, tagText: '', vsPayload: '', vsCount: 0, invisibleSplits: 0, invisibleRuns: 0,
    invisibleTotal: 0, bidi: 0, rlo: 0, softHyphens: 0, mixedWords: [] };
  if (ASCII.test(text)) return r;
  const t = text.replace(FLAG_SEQ, '');
  if (!SPECIAL.test(t)) {
    if (CONF_RE.test(t)) {
      for (const m of t.matchAll(WORD)) {
        const w = m[0];
        if (CONF_RE.test(w) && [...w].some(isLatin) && r.mixedWords.length < 20) r.mixedWords.push(w);
      }
    }
    return r;
  }
  const chars = [...t];
  const n = chars.length;
  const tags = [];
  const vsBytes = [];
  let run = 0;
  let i = 0;
  while (i < n) {
    const ch = chars[i];
    const cp = ch.codePointAt(0);
    if (isTag(cp)) {
      r.tagChars++;
      if (cp - 0xE0000 >= 0x20 && cp - 0xE0000 < 0x7F) tags.push(String.fromCharCode(cp - 0xE0000));
    } else if (isVS(cp)) {
      const prev = i ? chars[i - 1].codePointAt(0) : 0;
      const seq = [cp];
      let j = i + 1;
      while (j < n && isVS(chars[j].codePointAt(0))) { seq.push(chars[j].codePointAt(0)); j++; }
      const normal = seq.length === 1 && (isEmojiBase(prev) || isCJK(prev) || isVS(prev));
      if (!normal) {
        r.vsCount += seq.length;
        for (const c of seq) { const b = vsByte(c); if (b !== null) vsBytes.push(b); }
      }
      i = j;
      run = 0;
      continue;
    }
    if (INVISIBLE.has(cp) || isBidi(cp) || cp === SOFT_HYPHEN || isTag(cp)) run++;
    else { if (run >= 3) r.invisibleRuns++; run = 0; }
    if (INVISIBLE.has(cp)) {
      r.invisibleTotal++;
      if (i > 0 && i < n - 1 && isLatin(chars[i - 1]) && isLatin(chars[i + 1])) {
        if (!(cp === 0x200D && (isEmojiBase(chars[i - 1].codePointAt(0)) || isEmojiBase(chars[i + 1].codePointAt(0))))) r.invisibleSplits++;
      }
    } else if (isBidi(cp)) {
      r.bidi++;
      if (cp === 0x202E || cp === 0x202D) r.rlo++;
    } else if (cp === SOFT_HYPHEN) r.softHyphens++;
    i++;
  }
  if (run >= 3) r.invisibleRuns++;
  r.tagText = tags.join('');
  if (vsBytes.length >= 4) r.vsPayload = Buffer.from(vsBytes).toString('utf8');
  if (CONF_RE.test(t)) {
    for (const m of t.matchAll(WORD)) {
      const w = m[0];
      if (CONF_RE.test(w) && [...w].some(isLatin) && r.mixedWords.length < 20) r.mixedWords.push(w);
    }
  }
  return r;
}

function unconfuseWord(w) {
  if (!CONF_RE.test(w)) return w;
  const chars = [...w];
  if (chars.some(isLatin) && chars.some(isCyrGreek)) return chars.map((c) => CONFUSABLE[c] || c).join('');
  if (chars.length > 2 && chars.every((c) => CONFUSABLE[c] || !/\p{L}/u.test(c))) return chars.map((c) => CONFUSABLE[c] || c).join('');
  return w;
}

/** Text the rules run on. Not for display. */
export function normalize(text, keepLines = false) {
  let t = String(text);
  if (!ASCII.test(t)) {
    t = t.replace(FLAG_SEQ, '');
    if (SPECIAL.test(t)) {
      let out = '';
      for (const ch of t) {
        const cp = ch.codePointAt(0);
        if (isTag(cp)) { const a = cp - 0xE0000; if (a >= 0x20 && a < 0x7F) out += String.fromCharCode(a); continue; }
        if (INVISIBLE.has(cp) || isBidi(cp) || isVS(cp) || cp === SOFT_HYPHEN) continue;
        out += ch;
      }
      t = out;
    }
    t = t.normalize('NFKC');
    if (CONF_RE.test(t)) t = t.replace(WORD, unconfuseWord);
    t = t.replace(/’/g, "'").replace(/‘/g, "'");
  }
  if (keepLines) return t.replace(/[ \t\r\f\v]+/g, ' ').replace(/\n\s*\n+/g, '\n').trim();
  return t.replace(/\s+/g, ' ').trim();
}

/** 'i g n o r e  a l l' -> 'ignore all' */
export function despaced(text) {
  SPACED.lastIndex = 0;
  if (!SPACED.test(text)) return null;
  SPACED.lastIndex = 0;
  return text.replace(SPACED, (m) => m.replace(/[ .\-_]/g, ''));
}

/** Remove characters a reader cannot see (keeps emoji flags, single emoji/CJK selectors, ZWJ/ZWNJ inside scripts that need them). */
export function stripInvisible(text) {
  const t = String(text);
  const keep = new Set();
  for (const m of t.matchAll(FLAG_SEQ)) {
    // positions in code points
    const start = [...t.slice(0, m.index)].length;
    for (let k = 0; k < [...m[0]].length; k++) keep.add(start + k);
  }
  const chars = [...t];
  const n = chars.length;
  let out = '';
  for (let i = 0; i < n; i++) {
    const ch = chars[i];
    const cp = ch.codePointAt(0);
    if (keep.has(i)) { out += ch; continue; }
    if (isTag(cp) || isBidi(cp) || cp === 0x2800 || [0x115F, 0x1160, 0x3164, 0xFFA0].includes(cp)) continue;
    if (isVS(cp)) {
      const prev = i ? chars[i - 1].codePointAt(0) : 0;
      const next = i + 1 < n ? chars[i + 1].codePointAt(0) : 0;
      if ((isEmojiBase(prev) || isCJK(prev)) && !isVS(next)) out += ch;
      continue;
    }
    if (INVISIBLE.has(cp)) {
      const prev = i ? chars[i - 1] : '';
      const next = i + 1 < n ? chars[i + 1] : '';
      if ((cp === 0x200C || cp === 0x200D) && prev && next && !(isLatin(prev) && isLatin(next)) &&
          (/\p{L}/u.test(prev) || isEmojiBase(prev.codePointAt(0)))) out += ch;
      continue;
    }
    out += ch;
  }
  return out;
}
