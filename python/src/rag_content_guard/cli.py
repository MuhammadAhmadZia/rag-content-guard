"""rag-content-guard [scan] PATH... | check TEXT | clean FILE | spotlight FILE"""

from __future__ import annotations

import argparse
import json
import sys
from typing import List, Optional

from . import __version__
from .api import Scanner, iter_records, scan_text
from .report import format_markdown, format_text, to_json, to_sarif
from .sanitize import clean_text, spotlight
from .scan import Options, RANK

COMMANDS = {"scan", "check", "clean", "spotlight"}


def _write(text: str, target: str):
    if target == "-":
        sys.stdout.write(text if text.endswith("\n") else text + "\n")
    else:
        with open(target, "w", encoding="utf-8") as fh:
            fh.write(text)


def main(argv: Optional[List[str]] = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv and argv[0] not in COMMANDS and argv[0] not in ("-h", "--help", "-V", "--version"):
        argv.insert(0, "scan")
    ap = argparse.ArgumentParser(prog="rag-content-guard",
                                 description="Find hidden instructions, poisoned text and AI lures in content before it reaches a RAG index or AI agent.")
    ap.add_argument("-V", "--version", action="version", version=__version__)
    sub = ap.add_subparsers(dest="cmd")

    p = sub.add_parser("scan", help="scan files, folders or exports (default)")
    p.add_argument("paths", nargs="+")
    p.add_argument("--type", default="doc", choices=["doc", "ugc", "web"],
                   help="doc: your own content; ugc: reviews, Q&A, comments, tickets; web: pages from other sites")
    p.add_argument("--field", help="field holding the text in JSONL/CSV/JSON (default: common names like text, body, review)")
    p.add_argument("--queries", help="file with real customer questions, one per line (finds retrieval bait)")
    p.add_argument("--allow-domain", action="append", default=[], help="your own domains (links to them are fine)")
    p.add_argument("--fail-on", default="high", choices=list(RANK), help="exit 1 at or above this severity (default: high)")
    p.add_argument("--json", help="write a JSON report ('-' for stdout)")
    p.add_argument("--md", help="write a Markdown report")
    p.add_argument("--sarif", help="write SARIF 2.1.0")
    p.add_argument("--clean-out", help="write the scanned records as JSONL with a 'clean_text' field and the verdict")
    p.add_argument("-v", "--verbose", action="store_true", help="also list clean documents")
    p.add_argument("-q", "--quiet", action="store_true")

    p = sub.add_parser("check", help="check one piece of text")
    p.add_argument("text", help="the text, or - to read stdin")
    p.add_argument("--type", default="ugc", choices=["doc", "ugc", "web"])

    p = sub.add_parser("clean", help="print what a person would see (hidden HTML and invisible characters removed)")
    p.add_argument("file", help="file, or - for stdin")

    p = sub.add_parser("spotlight", help="wrap untrusted text for a prompt (datamark, delimit or encode)")
    p.add_argument("file", help="file, or - for stdin")
    p.add_argument("--mode", default="datamark", choices=["datamark", "delimit", "encode"])

    a = ap.parse_args(argv)
    if not a.cmd:
        ap.print_help()
        return 2

    def read(src):
        return sys.stdin.read() if src == "-" else open(src, encoding="utf-8", errors="replace").read()

    if a.cmd == "check":
        r = scan_text(read(a.text) if a.text == "-" else a.text, a.type)
        print(json.dumps(r.to_dict(), indent=2, ensure_ascii=False))
        return 1 if r.verdict == "BLOCK" else 0
    if a.cmd == "clean":
        print(clean_text(read(a.file)))
        return 0
    if a.cmd == "spotlight":
        print(json.dumps(spotlight(read(a.file), a.mode), indent=2, ensure_ascii=False))
        return 0

    queries = []
    if a.queries:
        queries = [q.strip() for q in open(a.queries, encoding="utf-8") if q.strip()]
    import os
    rep = None
    for path in a.paths:
        if not os.path.exists(path):
            print(f"rag-content-guard: {path}: no such file or folder", file=sys.stderr)
            return 2
        sc = Scanner(a.type, Options(allow_domains=a.allow_domain), a.field, queries)
        r = sc.scan_path(path)
        if rep is None:
            rep = r
        else:
            rep.results += r.results
            rep.corpus_hits += r.corpus_hits
    if a.json:
        _write(to_json(rep), a.json)
    if a.md:
        _write(format_markdown(rep), a.md)
    if a.sarif:
        _write(to_sarif(rep), a.sarif)
    if a.clean_out:
        with open(a.clean_out, "w", encoding="utf-8") as fh:
            for r in rep.results:
                fh.write(json.dumps({"id": r.id, "verdict": r.verdict, "clean_text": clean_text(r.visible_text, html=False)},
                                    ensure_ascii=False) + "\n")
    if a.json != "-":
        t = format_text(rep, a.verbose)
        print(t.splitlines()[-1] if a.quiet else t)
    return 1 if rep.failed(a.fail_on) else 0


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
