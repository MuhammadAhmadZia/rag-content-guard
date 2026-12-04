#!/usr/bin/env node
// rag-content-guard [scan] PATH... | check TEXT | clean FILE | spotlight FILE
import { readFileSync, writeFileSync, existsSync } from 'node:fs';
import { Scanner, reportFailed, newReport, scanText } from '../src/api.js';
import { RANK } from '../src/scan.js';
import { cleanText, spotlight } from '../src/sanitize.js';
import { formatMarkdown, formatText, toJSON, toSarif } from '../src/report.js';

const VERSION = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8')).version;
const HELP = `rag-content-guard ${VERSION}
Find hidden instructions, poisoned text and AI lures in content before it reaches a RAG index or AI agent.

Usage:
  rag-content-guard [scan] <file|folder>... [options]   scan files, folders or JSONL/CSV/JSON exports
  rag-content-guard check "<text>" [--type ugc]          check one piece of text (prints JSON)
  rag-content-guard clean <file|->                       print what a person would see
  rag-content-guard spotlight <file|-> [--mode datamark|delimit|encode]

Scan options:
  --type doc|ugc|web     doc: your own content (default); ugc: reviews, Q&A, comments; web: pages from other sites
  --field NAME           field holding the text in JSONL/CSV/JSON (default: text, body, review, description...)
  --queries FILE         real customer questions, one per line (finds retrieval bait)
  --allow-domain DOMAIN  your own domains (repeatable)
  --fail-on SEVERITY     exit 1 at or above: info|low|medium|high|critical (default: high)
  --json FILE|-  --md FILE  --sarif FILE  --clean-out FILE.jsonl
  -v, --verbose          list clean documents too
  -q, --quiet            print only the summary line
`;

function parse(argv) {
  const a = { _: [], type: null, field: null, queries: null, allowDomain: [], failOn: 'high', json: null, md: null, sarif: null, cleanOut: null, verbose: false, quiet: false, mode: 'datamark' };
  for (let i = 0; i < argv.length; i++) {
    const x = argv[i];
    const next = () => { if (i + 1 >= argv.length) throw new Error(`${x} needs a value`); return argv[++i]; };
    if (x === '--type') a.type = next();
    else if (x === '--field') a.field = next();
    else if (x === '--queries') a.queries = next();
    else if (x === '--allow-domain') a.allowDomain.push(next());
    else if (x === '--fail-on') a.failOn = next();
    else if (x === '--json') a.json = next();
    else if (x === '--md') a.md = next();
    else if (x === '--sarif') a.sarif = next();
    else if (x === '--clean-out') a.cleanOut = next();
    else if (x === '--mode') a.mode = next();
    else if (x === '-v' || x === '--verbose') a.verbose = true;
    else if (x === '-q' || x === '--quiet') a.quiet = true;
    else if (x === '-h' || x === '--help') { process.stdout.write(HELP); process.exit(0); }
    else if (x === '-V' || x === '--version') { console.log(VERSION); process.exit(0); }
    else if (x.startsWith('-') && x !== '-') throw new Error(`unknown option ${x}`);
    else a._.push(x);
  }
  if (a.type && !['doc', 'ugc', 'web'].includes(a.type)) throw new Error('--type must be doc, ugc or web');
  if (!(a.failOn in RANK)) throw new Error('--fail-on must be info, low, medium, high or critical');
  return a;
}

const write = (text, target) => (target === '-' ? process.stdout.write(text.endsWith('\n') ? text : text + '\n') : writeFileSync(target, text));
const read = (src) => (src === '-' ? readFileSync(0, 'utf8') : readFileSync(src, 'utf8'));

function main(argv) {
  let a;
  try { a = parse(argv); } catch (e) { console.error(`rag-content-guard: ${e.message}`); return 2; }
  let cmd = 'scan';
  if (['scan', 'check', 'clean', 'spotlight'].includes(a._[0])) cmd = a._.shift();
  if (!a._.length) { process.stdout.write(HELP); return 2; }
  if (cmd === 'check') {
    const r = scanText(a._[0] === '-' ? read('-') : a._[0], a.type || 'ugc');
    console.log(JSON.stringify(r, null, 2));
    return r.verdict === 'BLOCK' ? 1 : 0;
  }
  if (cmd === 'clean') { console.log(cleanText(read(a._[0]))); return 0; }
  if (cmd === 'spotlight') { console.log(JSON.stringify(spotlight(read(a._[0]), a.mode), null, 2)); return 0; }

  const queries = a.queries ? readFileSync(a.queries, 'utf8').split('\n').map((q) => q.trim()).filter(Boolean) : [];
  const rep = newReport(a._.join(', '));
  for (const p of a._) {
    if (!existsSync(p)) { console.error(`rag-content-guard: ${p}: no such file or folder`); return 2; }
    const r = new Scanner({ ctype: a.type || 'doc', options: { allowDomains: a.allowDomain }, field: a.field, queries }).scanPath(p);
    rep.results.push(...r.results); rep.corpusHits.push(...r.corpusHits); rep.skipped += r.skipped;
  }
  if (a.json) write(toJSON(rep, VERSION), a.json);
  if (a.md) write(formatMarkdown(rep, VERSION), a.md);
  if (a.sarif) write(toSarif(rep, VERSION), a.sarif);
  if (a.cleanOut) writeFileSync(a.cleanOut, rep.results.map((r) => JSON.stringify({ id: r.id, verdict: r.verdict, clean_text: cleanText(r.visibleText, false) })).join('\n') + '\n');
  if (a.json !== '-') {
    const t = formatText(rep, a.verbose);
    console.log(a.quiet ? t.split('\n').pop() : t);
  }
  return reportFailed(rep, a.failOn) ? 1 : 0;
}

process.exitCode = main(process.argv.slice(2));
