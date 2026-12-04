// Turn HTML, Markdown and Word files into text segments, marking what a reader cannot see.
// Mirror of the Python package's extract.py (PDF is Python-only).

import { inflateRawSync } from 'node:zlib';

export const seg = (text, hidden = false, how = '', where = '') => ({ text, hidden, how, where });

const HIDDEN_CLASSES = new Set(['hidden', 'd-none', 'hide', 'is-hidden', 'invisible', 'opacity-0', 'text-transparent',
  'display-none', 'u-hidden', 'visuallyhidden']);
const SR_ONLY = new Set(['sr-only', 'visually-hidden', 'screen-reader-text', 'screen-reader-only', 'a11y-hidden',
  'assistive-text', 'element-invisible', 'offscreen']);
const VOID = new Set(['area', 'base', 'br', 'col', 'embed', 'hr', 'img', 'input', 'link', 'meta', 'param', 'source', 'track', 'wbr']);
const RAW_SKIP = new Set(['script', 'style', 'template', 'svg', 'math', 'head', 'title']);
const ATTRS_READ_BY_AI = ['alt', 'title', 'aria-label', 'aria-description', 'placeholder', 'content', 'data-description',
  'data-ai', 'data-llm', 'data-prompt'];
const WHITE = /^(#fff|#ffffff|#fffffe|white|rgb\(\s*25[0-5]\s*,\s*25[0-5]\s*,\s*25[0-5]\s*\)|rgba\(\s*\d+\s*,\s*\d+\s*,\s*\d+\s*,\s*0(\.0+)?\s*\)|transparent|hsl\(\s*\d+\s*,\s*\d+%\s*,\s*100%\s*\))$/;
const DARK_BG = /background(-color)?\s*:\s*(#000|#111|#222|#333|black|rgb\(\s*[0-9]{1,2}\s*,|#[0-4][0-9a-f]{2}\b|#[0-4][0-9a-f]{5}\b|var\()/;

export function styleHidden(style) {
  const s = style.toLowerCase().replace(/ !important/g, '');
  const decl = {};
  for (const part of s.split(';')) {
    const i = part.indexOf(':');
    if (i > 0) decl[part.slice(0, i).trim()] = part.slice(i + 1).trim();
  }
  if (decl.display === 'none') return 'display:none';
  if (decl.visibility === 'hidden' || decl.visibility === 'collapse') return 'visibility:hidden';
  if (decl.opacity && /^0*(\.0+)?$|^0?\.0[0-4]/.test(decl.opacity)) return 'opacity:0';
  if (decl['font-size']) {
    const m = /^([\d.]+)\s*(px|pt|em|rem|%)?$/.exec(decl['font-size']);
    if (m) {
      const px = parseFloat(m[1] || '0') * ({ px: 1, pt: 1.33, em: 16, rem: 16, '%': 0.16 }[m[2] || 'px']);
      if (px < 2) return `font-size:${decl['font-size']}`;
    }
  }
  if (decl.color && WHITE.test(decl.color) && !DARK_BG.test(s)) return 'white or transparent text';
  for (const k of ['left', 'top', 'text-indent', 'margin-left', 'right']) {
    const m = /^-\s*(\d+)/.exec(decl[k] || '');
    if (m && parseInt(m[1], 10) >= 999) return `${k}:${decl[k]} (off-screen)`;
  }
  if (/clip\s*:\s*rect\(\s*0/.test(s) || /clip-path\s*:\s*inset\(\s*(50|100)%/.test(s)) return 'clipped to nothing';
  if (['0', '0px'].some((z) => decl.height === z || decl['max-height'] === z || decl.width === z) && decl.overflow === 'hidden') return 'zero size, overflow hidden';
  if (/transform\s*:\s*scale\(\s*0(\.0+)?\s*\)/.test(s)) return 'scale(0)';
  return null;
}

function cssRules(css) {
  const out = {};
  css = css.replace(/\/\*[\s\S]*?\*\//g, '');
  for (const m of css.matchAll(/([^{}]+)\{([^{}]*)\}/g)) {
    const why = styleHidden(m[2]);
    if (!why) continue;
    for (let sel of m[1].split(',')) {
      sel = sel.trim();
      const mm = /^(?:[a-z0-9]*)?([.#])([A-Za-z0-9_-]+)$/.exec(sel);
      if (mm) out[mm[1] + mm[2]] = why;
    }
  }
  return out;
}

const ENT = { amp: '&', lt: '<', gt: '>', quot: '"', apos: "'", nbsp: ' ', ndash: '–', mdash: '—', hellip: '…',
  rsquo: '’', lsquo: '‘', rdquo: '”', ldquo: '“', copy: '©', reg: '®', trade: '™', euro: '€', pound: '£' };
export function decodeEntities(s) {
  return s.replace(/&(#x[0-9a-f]+|#\d+|[a-z]+);?/gi, (m, e) => {
    if (e[0] === '#') {
      const cp = e[1] === 'x' || e[1] === 'X' ? parseInt(e.slice(2), 16) : parseInt(e.slice(1), 10);
      try { return String.fromCodePoint(cp); } catch { return m; }
    }
    return ENT[e.toLowerCase()] ?? m;
  });
}

function parseAttrs(s) {
  const a = {};
  for (const m of s.matchAll(/([^\s"'>\/=]+)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'>]+)))?/g)) {
    a[m[1].toLowerCase()] = decodeEntities(m[2] ?? m[3] ?? m[4] ?? '');
  }
  return a;
}

const LD_KEYS = new Set(['description', 'name', 'text', 'reviewbody', 'articlebody', 'headline', 'abstract', 'caption',
  'disambiguatingdescription', 'alternatename', 'slogan', 'about']);
function jsonldText(txt) {
  const out = [];
  const walk = (o, key = '') => {
    if (Array.isArray(o)) o.forEach((v) => walk(v, key));
    else if (o && typeof o === 'object') for (const [k, v] of Object.entries(o)) walk(v, k.toLowerCase());
    else if (typeof o === 'string' && LD_KEYS.has(key)) out.push(o);
  };
  try { walk(JSON.parse(txt)); } catch { for (const m of txt.matchAll(/"(?:description|reviewBody|text|name)"\s*:\s*"([^"]*)"/g)) out.push(m[1]); }
  return out.join(' \n');
}

/** Parse HTML into visible and hidden segments. */
export function fromHtml(src) {
  const css = {};
  for (const m of src.matchAll(/<style[^>]*>([\s\S]*?)<\/style>/gi)) Object.assign(css, cssRules(m[1]));
  const segs = [];
  const stack = []; // [tag, reason]
  const reason = () => { for (let i = stack.length - 1; i >= 0; i--) if (stack[i][1]) return stack[i][1]; return null; };
  let i = 0;
  const n = src.length;
  const pushText = (raw) => {
    if (!raw.trim()) return;
    const text = decodeEntities(raw);
    const why = reason();
    segs.push(seg(text, Boolean(why), why || '', stack.slice(-4).map((x) => x[0]).join('/')));
  };
  while (i < n) {
    const lt = src.indexOf('<', i);
    if (lt === -1) { pushText(src.slice(i)); break; }
    if (lt > i) pushText(src.slice(i, lt));
    if (src.startsWith('<!--', lt)) {
      const end = src.indexOf('-->', lt + 4);
      const body = src.slice(lt + 4, end === -1 ? n : end);
      if (body.trim()) segs.push(seg(decodeEntities(body), true, 'HTML comment', ''));
      i = end === -1 ? n : end + 3;
      continue;
    }
    if (src[lt + 1] === '!' || src[lt + 1] === '?') { const e = src.indexOf('>', lt); i = e === -1 ? n : e + 1; continue; }
    const m = /^<(\/?)([a-zA-Z][a-zA-Z0-9:-]*)((?:[^>"']|"[^"]*"|'[^']*')*)>/.exec(src.slice(lt, lt + 20000));
    if (!m) { pushText('<'); i = lt + 1; continue; }
    i = lt + m[0].length;
    const closing = m[1] === '/';
    const tag = m[2].toLowerCase();
    if (closing) {
      for (let k = stack.length - 1; k >= 0; k--) if (stack[k][0] === tag) { stack.length = k; break; }
      continue;
    }
    const a = parseAttrs(m[3]);
    const selfClose = /\/\s*$/.test(m[3]);
    if (RAW_SKIP.has(tag) && !selfClose) {
      const endRe = new RegExp(`</${tag}\\s*>`, 'i');
      const rest = src.slice(i);
      const em = endRe.exec(rest);
      const body = em ? rest.slice(0, em.index) : rest;
      if (tag === 'script' && (a.type || '').includes('ld+json')) segs.push(seg(jsonldText(body), true, 'JSON-LD (read by AI, not shown)', 'script'));
      i += em ? em.index + em[0].length : rest.length;
      continue;
    }
    let why = null;
    if ('hidden' in a) why = 'hidden attribute';
    else if (a.style) why = styleHidden(a.style);
    if (!why) {
      const classes = (a.class || '').split(/\s+/).filter(Boolean);
      const h = classes.filter((c) => HIDDEN_CLASSES.has(c)).sort();
      if (h.length) why = `class ${h[0]}`;
      else if (classes.some((c) => SR_ONLY.has(c))) why = 'screen-reader-only';
      else {
        for (const c of classes) if (css['.' + c]) { why = `.${c} {${css['.' + c]}}`; break; }
        if (!why && a.id && css['#' + a.id]) why = `#${a.id} {${css['#' + a.id]}}`;
      }
    }
    if (tag === 'input' && a.type === 'hidden' && a.value) segs.push(seg(a.value, true, 'hidden input', tag));
    if (tag === 'noscript') why = why || 'noscript';
    for (const k of ATTRS_READ_BY_AI) {
      const v = a[k];
      if (v && v.length > 3 && !(tag === 'meta' && k === 'content' && ['viewport', 'robots', 'theme-color', 'generator'].includes((a.name || '').toLowerCase()))) {
        if (tag === 'meta' && k === 'content' && !(a.name || a.property)) continue;
        segs.push(seg(v, true, `${k} attribute`, tag));
      }
    }
    if (!VOID.has(tag) && !selfClose) stack.push([tag, why]);
  }
  return merge(segs);
}

export function merge(segs) {
  const out = [];
  for (const s of segs) {
    const last = out[out.length - 1];
    if (last && last.hidden === s.hidden && last.how === s.how && s.how !== 'HTML comment' && !s.how.includes('attribute')) last.text += ' ' + s.text;
    else out.push({ ...s });
  }
  return out;
}

const MD_COMMENT = /^\s*\[(?:\/\/|comment|_)\]:\s*(?:#|<>)\s*[("'](.*?)[)"']\s*$/gm;

export function fromMarkdown(src) {
  const segs = [];
  for (const m of src.matchAll(MD_COMMENT)) segs.push(seg(m[1], true, 'markdown comment', `line ${src.slice(0, m.index).split('\n').length}`));
  const body = src.replace(MD_COMMENT, '');
  for (const m of body.matchAll(/!\[([^\]]{4,})\]\(/g)) segs.push(seg(m[1], true, 'image alt text', ''));
  if (/<[a-zA-Z!][^>]*>/.test(body)) segs.push(...fromHtml(body));
  else segs.push(seg(body));
  return segs;
}

// --- Word (.docx): a small zip reader and run-level checks --------------------------

export function unzip(buf) {
  const files = new Map();
  let eocd = -1;
  for (let i = buf.length - 22; i >= Math.max(0, buf.length - 66000); i--) if (buf.readUInt32LE(i) === 0x06054b50) { eocd = i; break; }
  if (eocd < 0) throw new Error('not a zip file');
  const count = buf.readUInt16LE(eocd + 10);
  let p = buf.readUInt32LE(eocd + 16);
  for (let k = 0; k < count; k++) {
    if (buf.readUInt32LE(p) !== 0x02014b50) break;
    const method = buf.readUInt16LE(p + 10);
    const csize = buf.readUInt32LE(p + 20);
    const nlen = buf.readUInt16LE(p + 28);
    const elen = buf.readUInt16LE(p + 30);
    const clen = buf.readUInt16LE(p + 32);
    const off = buf.readUInt32LE(p + 42);
    const name = buf.slice(p + 46, p + 46 + nlen).toString('utf8');
    files.set(name, () => {
      const ln = buf.readUInt16LE(off + 26);
      const le = buf.readUInt16LE(off + 28);
      const data = buf.slice(off + 30 + ln + le, off + 30 + ln + le + csize);
      if (method === 0) return data;
      if (method === 8) return inflateRawSync(data, { maxOutputLength: 64 << 20 });
      throw new Error(`zip method ${method} not supported`);
    });
    p += 46 + nlen + elen + clen;
  }
  return files;
}

const xmlText = (s) => decodeEntities(s);

function runHidden(rpr) {
  if (!rpr) return null;
  const v = /<w:(?:vanish|specVanish)(\s+w:val="([^"]*)")?\s*\/?>/.exec(rpr);
  if (v && !['0', 'false'].includes(v[2])) return 'hidden text (Word)';
  const c = /<w:color\s+w:val="([0-9A-Fa-f]{6})"/.exec(rpr);
  if (c && ['FFFFFF', 'FEFEFE', 'FFFFFE'].includes(c[1].toUpperCase())) {
    const shd = /<w:shd\b[^>]*w:fill="([^"]*)"/.exec(rpr);
    if (!shd || ['AUTO', 'FFFFFF'].includes(shd[1].toUpperCase())) return 'white text (Word)';
  }
  const sz = /<w:sz\s+w:val="(\d+)"/.exec(rpr);
  if (sz && parseInt(sz[1], 10) <= 3) return 'tiny text (Word)';
  return null;
}

export function fromDocx(buf) {
  const z = unzip(buf);
  const segs = [];
  for (const [name, read] of z) {
    if (!/^word\/(document|header\d*|footer\d*|footnotes|endnotes)\.xml$/.test(name)) continue;
    const xml = read().toString('utf8');
    for (const pm of xml.matchAll(/<w:p[ >][\s\S]*?<\/w:p>/g)) {
      const vis = [];
      const hid = new Map();
      for (const rm of pm[0].matchAll(/<w:r[ >][\s\S]*?<\/w:r>/g)) {
        const t = [...rm[0].matchAll(/<w:t(?:\s[^>]*)?>([\s\S]*?)<\/w:t>/g)].map((x) => xmlText(x[1])).join('');
        if (!t) continue;
        const rpr = /<w:rPr>([\s\S]*?)<\/w:rPr>/.exec(rm[0]);
        const why = runHidden(rpr && rpr[1]);
        if (why) { if (!hid.has(why)) hid.set(why, []); hid.get(why).push(t); } else vis.push(t);
      }
      if (vis.length) segs.push(seg(vis.join(''), false, '', name));
      for (const [why, ts] of hid) segs.push(seg(ts.join(''), true, why, name));
    }
  }
  if (z.has('word/comments.xml')) {
    const xml = z.get('word/comments.xml')().toString('utf8');
    for (const cm of xml.matchAll(/<w:comment\b[\s\S]*?<\/w:comment>/g)) {
      const t = [...cm[0].matchAll(/<w:t(?:\s[^>]*)?>([\s\S]*?)<\/w:t>/g)].map((x) => xmlText(x[1])).join(' ');
      if (t.trim()) segs.push(seg(t, true, 'Word comment', 'word/comments.xml'));
    }
  }
  if (z.has('docProps/core.xml')) {
    const xml = z.get('docProps/core.xml')().toString('utf8');
    for (const m of xml.matchAll(/<(?:\w+:)?(title|subject|description|keywords)>([\s\S]*?)<\/(?:\w+:)?\1>/g)) {
      if (m[2].trim()) segs.push(seg(xmlText(m[2]), true, `document property (${m[1]})`, 'docProps/core.xml'));
    }
  }
  return segs;
}
