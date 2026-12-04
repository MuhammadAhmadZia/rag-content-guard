// Public API: scan text, HTML, files, folders and record exports (mirror of api.py).

import { readFileSync, readdirSync, statSync, existsSync } from 'node:fs';
import { basename, extname, join, relative } from 'node:path';
import { nearDuplicates, retrievalBait } from './corpus.js';
import { fromDocx, fromHtml, fromMarkdown, seg } from './extract.js';
import { cleanText } from './sanitize.js';
import { RANK, scanSegments, severityOf, verdictOf } from './scan.js';

const TEXT_FIELDS = ['text', 'body', 'content', 'review', 'review_text', 'reviewbody', 'review_body', 'comment', 'message',
  'description', 'body_html', 'description_html', 'answer', 'question', 'title', 'summary', 'page_content', 'chunk', 'document', 'html'];
const AUTHOR_FIELDS = ['author', 'user', 'user_id', 'username', 'reviewer', 'reviewer_id', 'customer', 'customer_id', 'email', 'name'];
const ID_FIELDS = ['id', '_id', 'review_id', 'doc_id', 'product_id', 'sku', 'handle', 'url', 'source'];
const SKIP_DIRS = new Set(['.git', 'node_modules', '__pycache__', '.venv', 'venv', 'dist', 'build', '.next', '.astro']);
const TEXT_EXTS = new Set(['.txt', '.text', '.csv', '.tsv', '.log', '.rst', '.xml', '.yaml', '.yml']);

const looksHtml = (s) => /<(p|div|span|br|a|img|ul|li|h[1-6]|table|style|script|section|article|b|i|strong|em)\b[^>]*>/i.test(s);
const key = (k) => k.trim().toLowerCase().replace(/[\s-]+/g, '_');

/** Scan a string. HTML is detected and parsed for hidden parts. */
export function scanText(text, ctype = 'doc', { id = '', options = {} } = {}) {
  const t = String(text ?? '');
  const segs = looksHtml(t) ? fromHtml(t) : [seg(t)];
  return scanSegments(segs, { id, ctype, options, raw: t });
}

export function scanHtml(html, ctype = 'web', { id = '', options = {} } = {}) {
  return scanSegments(fromHtml(html), { id, ctype, options, raw: html });
}

function pick(rec, names, explicit) {
  if (explicit) {
    let v = rec;
    for (const p of explicit.split('.')) v = v && typeof v === 'object' ? v[p] : undefined;
    return typeof v === 'string' ? v : v == null ? null : JSON.stringify(v);
  }
  const low = Object.fromEntries(Object.keys(rec).map((k) => [key(k), k]));
  for (const n of names) if (n in low && ['string', 'number'].includes(typeof rec[low[n]])) return String(rec[low[n]]);
  return null;
}

function recordText(rec, field) {
  if (field) return pick(rec, [], field) || '';
  const low = Object.fromEntries(Object.keys(rec).map((k) => [key(k), k]));
  return TEXT_FIELDS.filter((n) => n in low && typeof rec[low[n]] === 'string' && rec[low[n]].trim()).map((n) => rec[low[n]]).join('\n');
}

/** Minimal RFC 4180 CSV reader (quoted fields, embedded newlines, ; or tab delimiters). */
export function parseCsv(text) {
  const first = text.slice(0, 4096).split('\n')[0];
  const delim = [',', ';', '\t', '|'].reduce((a, d) => (first.split(d).length > first.split(a).length ? d : a), ',');
  const rows = [];
  let row = []; let cell = ''; let q = false;
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (q) {
      if (c === '"') { if (text[i + 1] === '"') { cell += '"'; i++; } else q = false; } else cell += c;
    } else if (c === '"') q = true;
    else if (c === delim) { row.push(cell); cell = ''; }
    else if (c === '\n' || c === '\r') {
      if (c === '\r' && text[i + 1] === '\n') i++;
      row.push(cell); cell = '';
      if (row.length > 1 || row[0] !== '') rows.push(row);
      row = [];
    } else cell += c;
  }
  if (cell || row.length) { row.push(cell); rows.push(row); }
  if (!rows.length) return [];
  const head = rows[0];
  return rows.slice(1).map((r) => Object.fromEntries(head.map((h, i) => [h, r[i] ?? '']).filter(([h]) => h)));
}

export function* iterRecords(path) {
  const ext = extname(path).toLowerCase();
  const text = readFileSync(path, 'utf8');
  if (ext === '.jsonl' || ext === '.ndjson') {
    for (const line of text.split('\n')) {
      if (!line.trim()) continue;
      try { const o = JSON.parse(line); if (o && typeof o === 'object' && !Array.isArray(o)) yield o; } catch { /* skip */ }
    }
  } else if (ext === '.csv' || ext === '.tsv') {
    yield* parseCsv(text);
  } else if (ext === '.json') {
    let o = JSON.parse(text);
    if (o && !Array.isArray(o) && typeof o === 'object') {
      const lists = Object.values(o).filter((v) => Array.isArray(v) && v.length && typeof v[0] === 'object');
      o = lists.length ? lists[0] : [o];
    }
    for (const x of Array.isArray(o) ? o : []) if (x && typeof x === 'object') yield x;
  }
}

const hit = (rule, severity, title, detail = '', evidence = [], where = '') => ({ rule, severity, title, detail, evidence, where });

export class Scanner {
  constructor({ ctype = 'doc', options = {}, field = null, queries = [], dupThreshold = 0.8 } = {}) {
    Object.assign(this, { ctype, options, field, queries, dupThreshold });
    this.corpus = [];
  }

  add(rep, res, author = '') {
    if (this.queries.length && (res.type === 'ugc' || res.type === 'web')) {
      const q = retrievalBait(res.visibleText, this.queries);
      if (q.length) {
        const s = res.hits.some((h) => RANK[h.severity] >= RANK.medium) ? 'high' : 'medium';
        res.hits.push(hit('RAG-RETRIEVAL-BAIT', s, 'Copies a real customer question word for word', 'text built to be retrieved for that question (PoisonedRAG pattern)', q.slice(0, 3)));
        res.severity = severityOf(res); res.verdict = verdictOf(res);
      }
    }
    rep.results.push(res);
    this.corpus.push({ id: res.id, text: res.visibleText, author });
  }

  scanFile(path, rep, rel) {
    const ext = extname(path).toLowerCase();
    try {
      if (['.jsonl', '.ndjson', '.csv', '.tsv', '.json'].includes(ext)) {
        let n = 0;
        let i = 0;
        for (const rec of iterRecords(path)) {
          i++;
          const text = recordText(rec, this.field);
          if (!text.trim()) continue;
          const rid = pick(rec, ID_FIELDS, null) || String(i);
          this.add(rep, scanText(text, this.ctype, { id: `${rel}#${rid}`, options: this.options }), pick(rec, AUTHOR_FIELDS, null) || '');
          n++;
        }
        if (n || ext !== '.json') return;
      }
      if (['.html', '.htm', '.xhtml'].includes(ext)) {
        const src = readFileSync(path, 'utf8');
        this.add(rep, scanSegments(fromHtml(src), { id: rel, ctype: this.ctype, options: this.options, raw: src }));
      } else if (['.md', '.markdown', '.mdx'].includes(ext)) {
        const src = readFileSync(path, 'utf8');
        this.add(rep, scanSegments(fromMarkdown(src), { id: rel, ctype: this.ctype, options: this.options, raw: src }));
      } else if (ext === '.docx') {
        this.add(rep, scanSegments(fromDocx(readFileSync(path)), { id: rel, ctype: this.ctype, options: this.options }));
      } else if (ext === '.pdf') {
        const r = { id: rel, type: this.ctype, hits: [hit('RAG-UNREADABLE', 'low', 'PDF not checked', 'PDF hidden-text checks are in the Python package: pip install rag-content-guard')], score: 0, notes: [], visibleText: '' };
        r.severity = 'low'; r.verdict = 'OK';
        rep.results.push(r);
      } else if (TEXT_EXTS.has(ext) || ext === '' || ext === '.json') {
        const buf = readFileSync(path);
        if (buf.subarray(0, 4096).includes(0)) { rep.skipped++; return; }
        this.add(rep, scanText(buf.toString('utf8'), this.ctype, { id: rel, options: this.options }));
      } else rep.skipped++;
    } catch (e) {
      const r = { id: rel, type: this.ctype, hits: [hit('RAG-UNREADABLE', 'low', 'Could not read this file', String(e.message).slice(0, 200))], score: 0, notes: [], visibleText: '' };
      r.severity = 'low'; r.verdict = 'OK';
      rep.results.push(r);
    }
  }

  scanPath(path) {
    const rep = newReport(path);
    if (statSync(path).isDirectory()) {
      const walk = (dir) => {
        for (const name of readdirSync(dir).sort()) {
          const p = join(dir, name);
          const st = statSync(p);
          if (st.isDirectory()) { if (!SKIP_DIRS.has(name) && !name.startsWith('.')) walk(p); } else this.scanFile(p, rep, relative(path, p));
        }
      };
      walk(path);
    } else this.scanFile(path, rep, basename(path));
    this.finish(rep);
    return rep;
  }

  scanRecords(records, name = 'records') {
    const rep = newReport(name);
    let i = 0;
    for (const rec of records) {
      i++;
      const rid = pick(rec, ID_FIELDS, null) || String(i);
      this.add(rep, scanText(recordText(rec, this.field), this.ctype, { id: `${name}#${rid}`, options: this.options }), pick(rec, AUTHOR_FIELDS, null) || '');
    }
    this.finish(rep);
    return rep;
  }

  finish(rep) {
    for (const g of nearDuplicates(this.corpus, this.dupThreshold)) {
      const authors = new Set(g.map((i) => this.corpus[i].author).filter(Boolean));
      if (g.length >= 3 || authors.size >= 2) {
        rep.corpusHits.push({ documents: g.map((i) => this.corpus[i].id).slice(0, 50),
          ...hit('RAG-DUPLICATES', this.ctype === 'ugc' ? 'medium' : 'low', 'Near-identical texts',
            `${g.length} texts${authors.size ? ` from ${authors.size} authors` : ''} are almost the same (copy-paste campaign or spam)`,
            [this.corpus[g[0]].text.slice(0, 160)]) });
      }
    }
    this.corpus = [];
    return rep;
  }
}

export function newReport(root) {
  return { root, results: [], corpusHits: [], skipped: 0 };
}

export function reportVerdict(rep) {
  const v = rep.results.map((r) => r.verdict);
  if (v.includes('BLOCK')) return 'BLOCK';
  if (v.includes('REVIEW') || rep.corpusHits.some((h) => RANK[h.severity] >= RANK.medium)) return 'REVIEW';
  return 'OK';
}

export function reportCounts(rep) {
  const c = { BLOCK: 0, REVIEW: 0, OK: 0 };
  for (const r of rep.results) c[r.verdict]++;
  return c;
}

export function reportFailed(rep, threshold) {
  return rep.results.some((r) => r.hits.length && RANK[r.severity] >= RANK[threshold]) || rep.corpusHits.some((h) => RANK[h.severity] >= RANK[threshold]);
}

/** Scan a file or folder. ctype: 'doc' (your content), 'ugc' (reviews, Q&A, comments), 'web' (fetched pages). */
export function scan(path, { ctype = 'doc', allowDomains = [], queries = [], field = null } = {}) {
  if (!existsSync(path)) throw new Error(`${path}: no such file or folder`);
  return new Scanner({ ctype, options: { allowDomains }, field, queries }).scanPath(path);
}

/**
 * Split documents (LangChain.js Document, LlamaIndex node, object or string) into { kept, removed }.
 * With stripHidden, kept documents that had findings get only the text a person would see.
 */
export function filterDocuments(docs, { ctype = 'web', blockAt = 'high', options = {}, textAttr = 'pageContent', stripHidden = true } = {}) {
  const kept = [];
  const removed = [];
  for (let d of docs) {
    const text = typeof d === 'string' ? d : (d?.[textAttr] ?? d?.page_content ?? d?.text ?? '');
    const res = scanText(text, ctype, { options });
    if (res.hits.length && RANK[res.severity] >= RANK[blockAt]) { removed.push({ doc: d, result: res }); continue; }
    if (stripHidden && res.hits.length) {
      const clean = cleanText(text);
      if (typeof d === 'string') d = clean;
      else if (textAttr in d) d[textAttr] = clean;
      else if ('page_content' in d) d.page_content = clean;
      else if ('text' in d) d.text = clean;
    }
    kept.push(d);
  }
  return { kept, removed };
}
