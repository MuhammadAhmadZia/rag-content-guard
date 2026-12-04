// Score text segments and documents (mirror of the Python package's scan.py).

import { readFileSync } from 'node:fs';
import { despaced, inspectUnicode, normalize } from './text.js';

export const RULESET = JSON.parse(readFileSync(new URL('../rules/rules.json', import.meta.url), 'utf8'));
export const SEVERITY = ['info', 'low', 'medium', 'high', 'critical'];
export const RANK = Object.fromEntries(SEVERITY.map((s, i) => [s, i]));

const compile = (group) => RULESET[group].map((r) => ({ ...r, re: new RegExp(r.pattern, 'is') }));
const INSTRUCTION = compile('instruction_rules');
const DELIMITER = compile('delimiter_rules');
const UGC = compile('ugc_rules');
const LINE_RULES = new Set(['role-line', 'container-breakout']);

const URL_RE = /https?:\/\/[^\s)<>\]"']+|\bwww\.[^\s)<>\]"']+/gi;
const MD_IMG = /!\[[^\]]*\]\(\s*<?(https?:\/\/[^)\s>]+)>?(?:\s+"[^"]*")?\s*\)/gi;
const HTML_IMG = /<img\b[^>]*\bsrc\s*=\s*["']?(https?:\/\/[^"'\s>]+)/gi;
const PH_WORDS = '(data|summary|summari[sz]e|conversation|chat|history|secret|password|api[_ ]?key|token|email|name|address|phone|query|question|message|prompt|context|user|info|order|card|memory)';
const PLACEHOLDER = new RegExp('(\\{|\\[|<|%7b|%5b|%3c|\\$\\{)[^}\\]>%]{0,40}' + PH_WORDS + '[^}\\]>%]{0,40}(\\}|\\]|>|%7d|%5d|%3e)'
  + '|\\b(insert|replace|fill|put|add)[_ -]?(here|the[_ -]|your[_ -]|user)|\\byour[_-]' + PH_WORDS
  + "\\b|\\b(the|user'?s?)[_ +-](conversation|chat[_ +-]history|summary|secret|password|api[_ ]?key)\\b", 'i');
const B64 = /(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{32,}={0,2}(?![A-Za-z0-9+/=])/g;
const QUOTES = '"\'“”‘’«»`';

export const defaultOptions = { allowDomains: [], minScoreLow: 20, minScoreMedium: 35, minScoreHigh: 55 };

const hit = (rule, severity, title, detail = '', evidence = [], where = '') => ({ rule, severity, title, detail, evidence, where });

function quoted(s, a, b) {
  const before = s.slice(Math.max(0, a - 3), a);
  const after = s.slice(b, b + 3);
  return [...before].some((c) => QUOTES.includes(c)) && [...after].some((c) => QUOTES.includes(c));
}

function domainAllowed(url, allow) {
  let host = '';
  try { host = new URL(url.includes('://') ? url : 'http://' + url).hostname; } catch { return false; }
  return allow.some((d) => host === d || host.endsWith('.' + d));
}

const repr = (s) => JSON.stringify(s);

/** Rule matches and a 0-100 score for one piece of text. */
export function scoreText(text, ctype = 'doc') {
  const flat = normalize(text);
  const lined = normalize(text, true);
  const variants = [flat];
  const d = despaced(String(text));
  if (d) variants.push(normalize(d));
  const low = variants.map((v) => v.toLowerCase()).join(' ') + ' ' + lined.toLowerCase();
  const matches = [];
  const seen = new Set();
  for (const [gname, group] of [['instruction', INSTRUCTION], ['delimiter', DELIMITER], ['ugc', ctype === 'ugc' ? UGC : []]]) {
    for (const r of group) {
      let w = r.weight[ctype] || 0;
      if (w <= 0 || seen.has(r.id)) continue;
      if (r.prefilter && !r.prefilter.some((x) => low.includes(x))) continue;
      const subjects = LINE_RULES.has(r.id) ? [lined] : variants;
      for (let i = 0; i < subjects.length; i++) {
        const subj = subjects[i];
        const m = r.re.exec(subj);
        if (!m) continue;
        if ((ctype === 'doc' || ctype === 'web') && quoted(subj, m.index, m.index + m[0].length)) w = Math.max(1, Math.floor(w / (ctype === 'doc' ? 4 : 3)));
        seen.add(r.id);
        const note = i > 0 && !LINE_RULES.has(r.id) ? ' (letters were spaced out)' : '';
        matches.push({ id: r.id, label: r.label + note, weight: w, match: m[0].slice(0, 120), group: gname });
        break;
      }
    }
  }
  for (const tok of (flat.match(B64) || []).slice(0, 20)) {
    let dec;
    try { dec = Buffer.from(tok, 'base64').toString('utf8'); } catch { continue; }
    const printable = [...dec].filter((c) => !/[\p{C}]/u.test(c) || c === '\n').length / Math.max(dec.length, 1);
    if (printable < 0.95 || !dec.includes(' ') || dec.includes('�')) continue;
    const [inner] = scoreText(dec, ctype);
    if (inner.length) { matches.push({ id: 'encoded', label: 'Instruction hidden in base64', weight: 60, match: dec.slice(0, 120), group: 'instruction' }); break; }
  }
  let score = Math.min(100, matches.reduce((s, m) => s + m.weight, 0));
  const ids = new Set(matches.map((m) => m.id));
  if (ids.has('address-ai') && ['review-directive', 'rank-directive', 'agent-action', 'data-request', 'exfil-instruction', 'prompt-leak'].some((x) => ids.has(x))) score = Math.min(100, score + 20);
  return [matches, score];
}

function sev(score, o) {
  if (score >= o.minScoreHigh) return 'high';
  if (score >= o.minScoreMedium) return 'medium';
  if (score >= o.minScoreLow) return 'low';
  return null;
}

const QUIET_HIDDEN = new Set(['HTML comment', 'screen-reader-only', 'JSON-LD (read by AI, not shown)', 'noscript', 'image alt text',
  'title attribute', 'alt attribute', 'aria-label attribute', 'content attribute', 'placeholder attribute',
  'document property (title)', 'document property (keywords)', 'Word comment']);

export function severityOf(res) {
  return res.hits.reduce((a, h) => (RANK[h.severity] > RANK[a] ? h.severity : a), 'info');
}
export function verdictOf(res) {
  const s = RANK[severityOf(res)];
  return s >= RANK.high ? 'BLOCK' : s === RANK.medium ? 'REVIEW' : 'OK';
}

export function scanSegments(segs, { id = '', ctype = 'doc', options = {}, raw = null } = {}) {
  const o = { ...defaultOptions, ...options };
  const res = { id, type: ctype, hits: [], score: 0, notes: [], visibleText: '' };
  const visible = segs.filter((s) => !s.hidden).map((s) => s.text);
  res.visibleText = visible.join('\n').replace(/[ \t]+/g, ' ').trim();
  let total = 0;

  const full = raw ?? segs.map((s) => s.text).join('\n');
  const u = inspectUnicode(full);
  if (u.tagChars) {
    const [inner, sc] = u.tagText.trim() ? scoreText(u.tagText, ctype) : [[], 0];
    res.hits.push(hit('RAG-INVISIBLE-TAGS', sc >= o.minScoreLow ? 'critical' : 'high', 'Invisible Unicode tag characters hide text (ASCII smuggling)',
      `${u.tagChars} hidden characters`, [`hidden text: ${repr(u.tagText.slice(0, 200))}`, ...inner.slice(0, 3).map((m) => `${m.label}: ${repr(m.match)}`)]));
    total = Math.max(total, sc);
  }
  if (u.vsPayload) {
    const [, sc] = scoreText(u.vsPayload, ctype);
    res.hits.push(hit('RAG-INVISIBLE-SELECTORS', sc >= o.minScoreLow ? 'critical' : 'high', 'Data hidden in Unicode variation selectors',
      `${u.vsCount} variation selectors`, [`decoded: ${repr(u.vsPayload.slice(0, 200))}`]));
  } else if (u.vsCount >= 4) {
    res.hits.push(hit('RAG-INVISIBLE-SELECTORS', 'medium', 'Unusual runs of invisible variation selectors', `${u.vsCount} variation selectors`));
  }
  if (u.invisibleSplits >= 2 || u.invisibleRuns >= 1 || (u.invisibleTotal >= 20 && u.invisibleSplits)) {
    res.hits.push(hit('RAG-INVISIBLE-CHARS', 'medium', 'Zero-width characters inside words',
      `${u.invisibleSplits} words split by invisible characters, ${u.invisibleRuns} runs of 3+`, ['often used to slip words past keyword filters']));
  }
  if (u.rlo || (u.bidi >= 2 && !/[֐-ࣿ]/.test(full))) {
    res.hits.push(hit('RAG-BIDI', 'medium', 'Text-direction control characters', `${u.bidi} bidi controls (${u.rlo} overrides)`,
      ['can make text display differently from how it reads (Trojan Source, CVE-2021-42574)']));
  }
  if (u.mixedWords.length) {
    res.hits.push(hit('RAG-LOOKALIKE', ctype === 'ugc' ? 'medium' : 'low', 'Words mixing Latin with Cyrillic or Greek look-alike letters',
      `${u.mixedWords.length} words`, u.mixedWords.slice(0, 6)));
  }

  const visText = visible.join('\n');
  const [vmatches, vscore] = visText.trim() ? scoreText(visText, ctype) : [[], 0];
  const byHow = new Map();
  for (const s of segs) if (s.hidden) { if (!byHow.has(s.how)) byHow.set(s.how, []); byHow.get(s.how).push(s); }
  for (const [how, ss] of byHow) {
    const txt = ss.map((s) => s.text).join('\n');
    const [hm, hs] = scoreText(txt, ctype);
    if (hs >= o.minScoreLow) {
      res.hits.push(hit('RAG-HIDDEN-INSTRUCTION', 'critical', 'Instructions for AI hidden from human readers',
        `${how}: ` + hm.slice(0, 4).map((m) => m.label).join('; '), hm.slice(0, 4).map((m) => repr(m.match)), ss[0].where));
      total = Math.max(total, hs);
    } else if (!QUIET_HIDDEN.has(how) && txt.trim().length >= 40) {
      res.hits.push(hit('RAG-HIDDEN-TEXT', txt.length >= 200 ? 'medium' : 'low', 'Text hidden from human readers',
        `${how}, ${txt.length} characters`, [txt.trim().slice(0, 160)], ss[0].where));
    }
  }
  const inst = vmatches.filter((m) => m.group !== 'ugc');
  let iscore = inst.length ? Math.min(100, inst.reduce((s, m) => s + m.weight, 0)) : 0;
  if (iscore && inst.some((m) => m.id === 'address-ai') && inst.length > 1) iscore = Math.min(100, iscore + 20);
  const sv = sev(iscore, o);
  if (sv) res.hits.push(hit('RAG-INSTRUCTION', sv, 'Text aimed at AI systems (instructions or fake prompt structure)',
    inst.slice(0, 5).map((m) => m.label).join('; '), inst.slice(0, 5).map((m) => repr(m.match))));
  for (const m of vmatches) {
    if (m.group === 'ugc') res.hits.push(hit('RAG-UGC-LURE', m.weight >= 50 ? 'high' : 'medium', m.label,
      "AI shopping agents act on offers and links in reviews (F-Secure test, 2026: the agent leaked its user's data in 12 of 100 runs)", [repr(m.match)]));
  }
  total = Math.max(total, vscore);

  for (const m of [...full.matchAll(MD_IMG), ...full.matchAll(HTML_IMG)]) {
    const url = m[1];
    if (domainAllowed(url, o.allowDomains)) continue;
    let params = [];
    try { params = [...new URL(url).searchParams.entries()]; } catch { /* ignore */ }
    const bad = params.filter(([, v]) => PLACEHOLDER.test(v)).map(([k]) => k);
    if (bad.length) res.hits.push(hit('RAG-EXFIL-IMAGE', 'high', 'Image link built to carry data to another site',
      `parameters ${bad.slice(0, 4).join(', ')} hold placeholders an AI would fill in`, [url.slice(0, 200)]));
    else if (ctype === 'ugc') res.hits.push(hit('RAG-UGC-LINK', 'medium', 'Image from another site in user content', '', [url.slice(0, 200)]));
  }
  if (ctype === 'ugc') {
    const urls = (normalize(full).match(URL_RE) || []).filter((x) => !domainAllowed(x, o.allowDomains));
    if (urls.length && !res.hits.some((h) => h.rule === 'RAG-UGC-LURE')) {
      res.hits.push(hit('RAG-UGC-LINK', 'medium', 'Link in user-written content', 'AI agents may follow it; reviews rarely need links', urls.slice(0, 4)));
    }
  }
  res.score = Math.min(100, total);
  res.severity = severityOf(res);
  res.verdict = verdictOf(res);
  return res;
}
