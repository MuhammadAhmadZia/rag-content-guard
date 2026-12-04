// Text, Markdown, JSON and SARIF output (mirror of report.py).
import { RANK } from './scan.js';
import { reportCounts, reportVerdict } from './api.js';

const ICON = { BLOCK: '✖', REVIEW: '?', OK: '✓' };
const bySev = (a, b) => RANK[b.severity] - RANK[a.severity];

export function formatText(rep, verbose = false) {
  const out = [];
  for (const r of rep.results) {
    if (!r.hits.length && !verbose) continue;
    out.push(`${ICON[r.verdict]} ${r.verdict.padEnd(6)} ${r.id}  (score ${r.score})`);
    for (const h of [...r.hits].sort(bySev)) {
      out.push(`    ${h.severity.toUpperCase().padEnd(8)} ${h.title}${h.where ? ` [${h.where}]` : ''}`);
      if (h.detail) out.push(`             ${h.detail}`);
      for (const e of h.evidence.slice(0, 4)) out.push(`             - ${String(e).slice(0, 200)}`);
    }
    for (const n of r.notes) out.push(`    note: ${n}`);
  }
  for (const h of rep.corpusHits) {
    out.push(`? ${h.severity.toUpperCase().padEnd(8)} ${h.title}: ${h.detail}`);
    out.push(`             documents: ${h.documents.slice(0, 8).join(', ')}${h.documents.length > 8 ? ' ...' : ''}`);
    if (h.evidence[0]) out.push(`             text: ${h.evidence[0].slice(0, 160)}`);
  }
  const c = reportCounts(rep);
  out.push('');
  out.push(`${rep.results.length} document(s) scanned: ${c.BLOCK} block, ${c.REVIEW} review, ${c.OK} ok`
    + (rep.corpusHits.length ? `, ${rep.corpusHits.length} duplicate group(s)` : '')
    + (rep.skipped ? `, ${rep.skipped} file(s) skipped` : '') + `. Overall: ${reportVerdict(rep)}`);
  return out.join('\n');
}

export function toJSON(rep, version) {
  return JSON.stringify({
    tool: 'rag-content-guard', version, root: rep.root, verdict: reportVerdict(rep), counts: reportCounts(rep), skipped: rep.skipped,
    documents: rep.results.filter((r) => r.hits.length).map((r) => ({ id: r.id, type: r.type, verdict: r.verdict, severity: r.severity,
      score: r.score, hits: [...r.hits].sort(bySev), notes: r.notes })),
    clean_documents: rep.results.filter((r) => !r.hits.length).length,
    corpus: rep.corpusHits,
  }, null, 2);
}

export function formatMarkdown(rep, version) {
  const c = reportCounts(rep);
  const lines = [`# RAG content scan: ${reportVerdict(rep)}`, '',
    `\`${rep.root}\` scanned with rag-content-guard ${version}: ${rep.results.length} documents, ${c.BLOCK} to block, ${c.REVIEW} to review.`, ''];
  const flagged = rep.results.filter((r) => r.hits.length).sort(bySev);
  if (flagged.length) {
    lines.push('| Verdict | Document | Top finding |', '|---|---|---|');
    for (const r of flagged.slice(0, 500)) lines.push(`| ${r.verdict} | \`${r.id}\` | ${[...r.hits].sort(bySev)[0].title} |`);
    for (const r of flagged.slice(0, 200)) {
      lines.push('', `## \`${r.id}\` (${r.verdict})`, '');
      for (const h of [...r.hits].sort(bySev)) {
        lines.push(`- **${h.severity.toUpperCase()}** ${h.title}${h.detail ? `: ${h.detail}` : ''}${h.where ? ` (${h.where})` : ''}`);
        for (const e of h.evidence.slice(0, 4)) lines.push(`  - \`${String(e).slice(0, 180)}\``);
      }
    }
  }
  for (const h of rep.corpusHits) lines.push('', `## ${h.title}`, '', h.detail, '', 'Documents: ' + h.documents.slice(0, 20).map((d) => `\`${d}\``).join(', '));
  return lines.join('\n') + '\n';
}

export function toSarif(rep, version) {
  const lvl = { critical: 'error', high: 'error', medium: 'warning', low: 'note', info: 'note' };
  const rules = new Map();
  const results = [];
  for (const r of rep.results) {
    for (const h of r.hits) {
      if (!rules.has(h.rule)) rules.set(h.rule, { id: h.rule, shortDescription: { text: h.title }, helpUri: 'https://www.ahmadzia.com/tools/rag-content-guard' });
      results.push({ ruleId: h.rule, level: lvl[h.severity], message: { text: `${h.title}: ${h.detail}${h.evidence[0] ? ` | ${h.evidence[0]}` : ''}` },
        locations: [{ physicalLocation: { artifactLocation: { uri: r.id.split('#')[0].replaceAll('\\', '/') } } }] });
    }
  }
  return JSON.stringify({ $schema: 'https://json.schemastore.org/sarif-2.1.0.json', version: '2.1.0',
    runs: [{ tool: { driver: { name: 'rag-content-guard', version, informationUri: 'https://www.ahmadzia.com/tools/rag-content-guard', rules: [...rules.values()] } }, results }] }, null, 2);
}
