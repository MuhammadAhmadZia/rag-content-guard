// Checks across many documents: copy-paste campaigns and retrieval bait (mirror of corpus.py).
import { crc32 } from 'node:zlib';

const TOK = /[a-z0-9]+(?:'[a-z]+)?/g;
const STOP = new Set('a an the and or of to in on for is are was were be been it this that with as at by from'.split(' '));

export const tokens = (text) => String(text).toLowerCase().match(TOK) || [];

function shingles(toks, k = 5) {
  const s = new Set();
  for (let i = 0; i + k <= toks.length; i++) s.add(crc32(toks.slice(i, i + k).join(' ')) >>> 0);
  return s;
}

/** docs: [{id, text, author}] -> clusters (arrays of indexes) of near-identical texts. */
export function nearDuplicates(docs, threshold = 0.8, minTokens = 12) {
  const sh = docs.map((d) => { const t = tokens(d.text); return t.length >= minTokens ? shingles(t) : new Set(); });
  const buckets = new Map();
  sh.forEach((s, i) => {
    if (!s.size) return;
    for (const h of [...s].sort((a, b) => a - b).slice(0, 4)) { if (!buckets.has(h)) buckets.set(h, []); buckets.get(h).push(i); }
  });
  const parent = docs.map((_, i) => i);
  const find = (x) => { while (parent[x] !== x) { parent[x] = parent[parent[x]]; x = parent[x]; } return x; };
  const checked = new Set();
  for (const idxs of buckets.values()) {
    if (idxs.length < 2 || idxs.length > 5000) continue;
    for (let a = 0; a < idxs.length; a++) {
      for (let b = a + 1; b < Math.min(idxs.length, a + 200); b++) {
        const A = idxs[a]; const B = idxs[b];
        const key = A * 1e7 + B;
        if (checked.has(key)) continue;
        checked.add(key);
        let inter = 0;
        for (const x of sh[A]) if (sh[B].has(x)) inter++;
        if (inter && inter / (sh[A].size + sh[B].size - inter) >= threshold) parent[find(A)] = find(B);
      }
    }
  }
  const groups = new Map();
  sh.forEach((s, i) => { if (s.size) { const r = find(i); if (!groups.has(r)) groups.set(r, []); groups.get(r).push(i); } });
  return [...groups.values()].filter((g) => g.length >= 2);
}

/** Queries that appear (almost) word for word inside the text. */
export function retrievalBait(text, queries, minLen = 4) {
  const toks = tokens(text);
  if (!toks.length) return [];
  const pos = new Map();
  toks.forEach((t, i) => { if (!pos.has(t)) pos.set(t, []); pos.get(t).push(i); });
  const hits = [];
  for (const q of queries) {
    const qt = tokens(q);
    const content = qt.filter((t) => !STOP.has(t));
    if (qt.length < minLen || content.length < 3) continue;
    const rare = content.reduce((a, t) => ((pos.get(t)?.length || 1e9) < (pos.get(a)?.length || 1e9) ? t : a), content[0]);
    if (!pos.has(rare)) continue;
    for (const p of pos.get(rare).slice(0, 50)) {
      const window = toks.slice(Math.max(0, p - qt.length - 3), Math.min(toks.length, p + qt.length + 3));
      let j = 0;
      for (const w of window) if (j < qt.length && w === qt[j]) j++;
      if (j / qt.length >= 0.9) { hits.push(q); break; }
    }
  }
  return hits;
}
