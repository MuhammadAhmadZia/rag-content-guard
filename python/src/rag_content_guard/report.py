"""Text, Markdown, JSON and SARIF output."""

from __future__ import annotations

import json
import os

from .api import Report
from .scan import RANK

ICON = {"BLOCK": "✖", "REVIEW": "?", "OK": "✓"}


def format_text(rep: Report, verbose: bool = False) -> str:
    out = []
    for r in rep.results:
        if not r.hits and not verbose:
            continue
        out.append(f"{ICON[r.verdict]} {r.verdict:<6} {r.id}  (score {r.score})")
        for h in sorted(r.hits, key=lambda h: -RANK[h.severity]):
            out.append(f"    {h.severity.upper():<8} {h.title}" + (f" [{h.where}]" if h.where else ""))
            if h.detail:
                out.append(f"             {h.detail}")
            for e in h.evidence[:4]:
                out.append(f"             - {e[:200]}")
        for n in r.notes:
            out.append(f"    note: {n}")
    for ids, h in rep.corpus_hits:
        out.append(f"? {h.severity.upper():<8} {h.title}: {h.detail}")
        out.append(f"             documents: {', '.join(ids[:8])}{' ...' if len(ids) > 8 else ''}")
        for e in h.evidence[:1]:
            out.append(f"             text: {e[:160]}")
    c = rep.counts()
    out.append("")
    out.append(f"{len(rep.results)} document(s) scanned: {c['BLOCK']} block, {c['REVIEW']} review, {c['OK']} ok"
               + (f", {len(rep.corpus_hits)} duplicate group(s)" if rep.corpus_hits else "")
               + (f", {rep.skipped} file(s) skipped" if rep.skipped else "") + f". Overall: {rep.verdict}")
    return "\n".join(out)


def format_markdown(rep: Report) -> str:
    from . import __version__
    c = rep.counts()
    lines = [f"# RAG content scan: {rep.verdict}", "",
             f"`{rep.root}` scanned with rag-content-guard {__version__}: {len(rep.results)} documents, "
             f"{c['BLOCK']} to block, {c['REVIEW']} to review.", ""]
    flagged = [r for r in rep.results if r.hits]
    if flagged:
        lines += ["| Verdict | Document | Top finding |", "|---|---|---|"]
        for r in sorted(flagged, key=lambda r: -RANK[r.severity])[:500]:
            top = max(r.hits, key=lambda h: RANK[h.severity])
            lines.append(f"| {r.verdict} | `{r.id}` | {top.title} |")
        for r in sorted(flagged, key=lambda r: -RANK[r.severity])[:200]:
            lines += ["", f"## `{r.id}` ({r.verdict})", ""]
            for h in sorted(r.hits, key=lambda h: -RANK[h.severity]):
                lines.append(f"- **{h.severity.upper()}** {h.title}" + (f": {h.detail}" if h.detail else "") + (f" ({h.where})" if h.where else ""))
                for e in h.evidence[:4]:
                    lines.append(f"  - `{e[:180]}`")
    for ids, h in rep.corpus_hits:
        lines += ["", f"## {h.title}", "", h.detail, "", "Documents: " + ", ".join(f"`{i}`" for i in ids[:20])]
    return "\n".join(lines) + "\n"


def to_json(rep: Report) -> str:
    return json.dumps(rep.to_dict(), indent=2, ensure_ascii=False)


def to_sarif(rep: Report) -> str:
    from . import __version__
    lvl = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}
    rules, results = {}, []
    for r in rep.results:
        for h in r.hits:
            rules.setdefault(h.rule, {"id": h.rule, "shortDescription": {"text": h.title},
                                      "helpUri": "https://www.ahmadzia.com/tools/rag-content-guard"})
            uri = r.id.split("#")[0].replace(os.sep, "/")
            results.append({"ruleId": h.rule, "level": lvl[h.severity],
                            "message": {"text": f"{h.title}: {h.detail}" + (f" | {h.evidence[0]}" if h.evidence else "")},
                            "locations": [{"physicalLocation": {"artifactLocation": {"uri": uri}}}]})
    return json.dumps({"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
                       "runs": [{"tool": {"driver": {"name": "rag-content-guard", "version": __version__,
                                                     "informationUri": "https://www.ahmadzia.com/tools/rag-content-guard",
                                                     "rules": list(rules.values())}}, "results": results}]}, indent=2)
