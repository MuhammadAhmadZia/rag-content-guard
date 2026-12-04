"""Public API: scan text, HTML, files, folders and record exports (JSONL / CSV / JSON)."""

from __future__ import annotations

import csv
import io
import json
import os
import re
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, Iterator, List, Optional, Sequence, Tuple

from .corpus import near_duplicates, retrieval_bait
from .extract import Segment, from_docx, from_html, from_markdown, from_pdf
from .scan import Hit, Options, Result, scan_segments, RANK

TEXT_FIELDS = ["text", "body", "content", "review", "review_text", "reviewbody", "review_body", "comment", "message",
               "description", "body_html", "description_html", "answer", "question", "title", "summary", "page_content",
               "chunk", "document", "html"]
AUTHOR_FIELDS = ["author", "user", "user_id", "username", "reviewer", "reviewer_id", "customer", "customer_id", "email", "name"]
ID_FIELDS = ["id", "_id", "review_id", "doc_id", "product_id", "sku", "handle", "url", "source"]
SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build", ".next", ".astro"}
TEXT_EXTS = {".txt", ".text", ".csv", ".tsv", ".log", ".rst", ".xml", ".yaml", ".yml"}


def _looks_html(s: str) -> bool:
    return bool(re.search(r"<(p|div|span|br|a|img|ul|li|h[1-6]|table|style|script|section|article|b|i|strong|em)\b[^>]*>", s, re.I))


def scan_text(text: str, ctype: str = "doc", doc_id: str = "", options: Optional[Options] = None) -> Result:
    """Scan a string. HTML is detected and parsed for hidden parts."""
    segs = from_html(text) if _looks_html(text) else [Segment(text)]
    return scan_segments(segs, doc_id, ctype, options, raw=text)


def scan_html(html: str, ctype: str = "web", doc_id: str = "", options: Optional[Options] = None) -> Result:
    return scan_segments(from_html(html), doc_id, ctype, options, raw=html)


@dataclass
class Report:
    root: str
    results: List[Result] = field(default_factory=list)
    corpus_hits: List[Tuple[List[str], Hit]] = field(default_factory=list)
    skipped: int = 0

    @property
    def verdict(self) -> str:
        v = [r.verdict for r in self.results]
        corpus_review = any(RANK[h.severity] >= RANK["medium"] for _, h in self.corpus_hits)
        return "BLOCK" if "BLOCK" in v else ("REVIEW" if "REVIEW" in v or corpus_review else "OK")

    def counts(self) -> Dict[str, int]:
        c = {"BLOCK": 0, "REVIEW": 0, "OK": 0}
        for r in self.results:
            c[r.verdict] += 1
        return c

    def failed(self, threshold: str) -> bool:
        return any(RANK[r.severity] >= RANK[threshold] and r.hits for r in self.results) or \
            any(RANK[h.severity] >= RANK[threshold] for _, h in self.corpus_hits)

    def to_dict(self):
        from . import __version__
        return {"tool": "rag-content-guard", "version": __version__, "root": self.root, "verdict": self.verdict,
                "counts": self.counts(), "skipped": self.skipped,
                "documents": [r.to_dict() for r in self.results if r.hits],
                "clean_documents": sum(1 for r in self.results if not r.hits),
                "corpus": [{"documents": ids, **h.to_dict()} for ids, h in self.corpus_hits]}


def _pick(rec: Dict[str, Any], names: Sequence[str], explicit: Optional[str]) -> Optional[str]:
    if explicit:
        v = rec
        for part in explicit.split("."):
            v = v.get(part) if isinstance(v, dict) else None
        return v if isinstance(v, str) else (json.dumps(v) if v is not None else None)
    low = {re.sub(r"[\s\-]+", "_", k.strip().lower()): k for k in rec}
    for n in names:
        if n in low and isinstance(rec[low[n]], (str, int)):
            return str(rec[low[n]])
    return None


def _records_text(rec: Dict[str, Any], field_: Optional[str]) -> str:
    if field_:
        return _pick(rec, [], field_) or ""
    low = {re.sub(r"[\s\-]+", "_", k.strip().lower()): k for k in rec}
    parts = [str(rec[low[n]]) for n in TEXT_FIELDS if n in low and isinstance(rec[low[n]], str) and rec[low[n]].strip()]
    return "\n".join(parts)


def iter_records(path: str) -> Iterator[Dict[str, Any]]:
    ext = os.path.splitext(path)[1].lower()
    with open(path, encoding="utf-8", errors="replace", newline="") as fh:
        if ext in (".jsonl", ".ndjson"):
            for line in fh:
                line = line.strip()
                if line:
                    try:
                        o = json.loads(line)
                    except ValueError:
                        continue
                    if isinstance(o, dict):
                        yield o
        elif ext in (".csv", ".tsv"):
            sample = fh.read(4096)
            fh.seek(0)
            try:
                dialect = csv.Sniffer().sniff(sample, delimiters=",;\t|")
            except csv.Error:
                dialect = csv.excel_tab if ext == ".tsv" else csv.excel
            csv.field_size_limit(1 << 24)
            for row in csv.DictReader(fh, dialect=dialect):
                yield {k: v for k, v in row.items() if k}
        elif ext == ".json":
            o = json.load(fh)
            if isinstance(o, dict):
                # common export shapes: {"products": [...]}, {"data": [...]}, {"reviews": [...]}
                lists = [v for v in o.values() if isinstance(v, list) and v and isinstance(v[0], dict)]
                o = lists[0] if lists else [o]
            for x in o if isinstance(o, list) else []:
                if isinstance(x, dict):
                    yield x


class Scanner:
    def __init__(self, ctype: str = "doc", options: Optional[Options] = None, field: Optional[str] = None,
                 queries: Sequence[str] = (), dup_threshold: float = 0.8):
        self.ctype = ctype
        self.o = options or Options()
        self.field = field
        self.queries = list(queries)
        self.dup_threshold = dup_threshold
        self._corpus: List[Tuple[str, str, str]] = []

    def _add(self, rep: Report, res: Result, author: str = ""):
        rep.results.append(res)
        self._corpus.append((res.id, res.visible_text, author))
        if self.queries and res.type in ("ugc", "web"):
            q = retrieval_bait(res.visible_text, self.queries)
            if q:
                sev = "high" if any(RANK[h.severity] >= RANK["medium"] for h in res.hits) else "medium"
                res.hits.append(Hit("RAG-RETRIEVAL-BAIT", sev, "Copies a real customer question word for word",
                                    "text built to be retrieved for that question (PoisonedRAG pattern)", q[:3]))

    def scan_file(self, path: str, rep: Report, rel: str):
        ext = os.path.splitext(path)[1].lower()
        try:
            if ext in (".jsonl", ".ndjson", ".csv", ".tsv") or (ext == ".json" and os.path.getsize(path) > 0):
                n = 0
                for i, rec in enumerate(iter_records(path)):
                    text = _records_text(rec, self.field)
                    if not text.strip():
                        continue
                    rid = _pick(rec, ID_FIELDS, None) or str(i + 1)
                    author = _pick(rec, AUTHOR_FIELDS, None) or ""
                    res = scan_text(text, self.ctype, f"{rel}#{rid}", self.o)
                    self._add(rep, res, author)
                    n += 1
                if n or ext != ".json":
                    return
            if ext in (".html", ".htm", ".xhtml"):
                src = open(path, encoding="utf-8", errors="replace").read()
                self._add(rep, scan_segments(from_html(src), rel, self.ctype, self.o, raw=src))
            elif ext in (".md", ".markdown", ".mdx"):
                src = open(path, encoding="utf-8", errors="replace").read()
                self._add(rep, scan_segments(from_markdown(src), rel, self.ctype, self.o, raw=src))
            elif ext == ".docx":
                segs = from_docx(open(path, "rb").read())
                self._add(rep, scan_segments(segs, rel, self.ctype, self.o))
            elif ext == ".pdf":
                segs, notes = from_pdf(open(path, "rb").read())
                res = scan_segments(segs, rel, self.ctype, self.o)
                res.notes += notes
                self._add(rep, res)
            elif ext in TEXT_EXTS or ext == "" or ext == ".json":
                src = open(path, encoding="utf-8", errors="replace").read()
                if "\x00" in src[:4096]:
                    rep.skipped += 1
                    return
                self._add(rep, scan_text(src, self.ctype, rel, self.o))
            else:
                rep.skipped += 1
        except Exception as e:  # damaged files must not stop a folder scan
            r = Result(id=rel, type=self.ctype)
            r.hits.append(Hit("RAG-UNREADABLE", "low", "Could not read this file", str(e)[:200]))
            rep.results.append(r)

    def scan_path(self, path: str) -> Report:
        rep = Report(root=path)
        if os.path.isdir(path):
            for dp, dns, fns in os.walk(path):
                dns[:] = sorted(d for d in dns if d not in SKIP_DIRS and not d.startswith("."))
                for fn in sorted(fns):
                    p = os.path.join(dp, fn)
                    self.scan_file(p, rep, os.path.relpath(p, path))
        else:
            self.scan_file(path, rep, os.path.basename(path))
        self.finish(rep)
        return rep

    def scan_records(self, records: Iterable[Dict[str, Any]], name: str = "records") -> Report:
        rep = Report(root=name)
        for i, rec in enumerate(records):
            text = _records_text(rec, self.field)
            rid = _pick(rec, ID_FIELDS, None) or str(i + 1)
            self._add(rep, scan_text(text, self.ctype, f"{name}#{rid}", self.o), _pick(rec, AUTHOR_FIELDS, None) or "")
        self.finish(rep)
        return rep

    def finish(self, rep: Report):
        groups = near_duplicates(self._corpus, self.dup_threshold)
        for g in groups:
            authors = {self._corpus[i][2] for i in g if self._corpus[i][2]}
            if len(g) >= 3 or len(authors) >= 2:
                ids = [self._corpus[i][0] for i in g]
                sev = "medium" if self.ctype == "ugc" else "low"
                rep.corpus_hits.append((ids[:50], Hit("RAG-DUPLICATES", sev, "Near-identical texts",
                                                      f"{len(g)} texts{f' from {len(authors)} authors' if authors else ''} are almost the same (copy-paste campaign or spam)",
                                                      [self._corpus[g[0]][1][:160]])))
        self._corpus = []


def scan(path: str, ctype: str = "doc", allow_domains: Sequence[str] = (), queries: Sequence[str] = (),
         field: Optional[str] = None) -> Report:
    """Scan a file or folder. ctype: 'doc' (your content), 'ugc' (reviews, Q&A, comments), 'web' (fetched pages)."""
    return Scanner(ctype, Options(allow_domains=list(allow_domains)), field, queries).scan_path(path)


def filter_documents(docs: Iterable[Any], ctype: str = "web", block_at: str = "high",
                     options: Optional[Options] = None, text_attr: str = "page_content",
                     strip_hidden: bool = True) -> Tuple[List[Any], List[Tuple[Any, Result]]]:
    """Split documents (LangChain Document, LlamaIndex node, dict or str) into (kept, removed).

    With strip_hidden, kept documents that had hidden parts or invisible
    characters get only the text a person would see.
    """
    from .sanitize import clean_text
    kept, removed = [], []
    for d in docs:
        if isinstance(d, str):
            text = d
        elif isinstance(d, dict):
            text = d.get(text_attr) or d.get("text") or ""
        else:
            text = getattr(d, text_attr, None) or getattr(d, "text", "") or ""
        res = scan_text(text, ctype, options=options)
        if res.hits and RANK[res.severity] >= RANK[block_at]:
            removed.append((d, res))
            continue
        if strip_hidden and res.hits:
            new = clean_text(text)
            if isinstance(d, str):
                d = new
            elif isinstance(d, dict):
                d[text_attr if text_attr in d else "text"] = new
            elif hasattr(d, text_attr):
                setattr(d, text_attr, new)
            elif hasattr(d, "text"):
                setattr(d, "text", new)
        kept.append(d)
    return kept, removed
