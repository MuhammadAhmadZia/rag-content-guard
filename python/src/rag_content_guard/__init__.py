"""rag-content-guard: find hidden instructions and poisoned content before it reaches your RAG index or AI agent.

    from rag_content_guard import scan_text, scan, filter_documents, spotlight
    r = scan_text(review_text, ctype="ugc")
    if r.verdict == "BLOCK": ...
"""

__version__ = "0.1.0"

from .scan import Options, Result, Hit, score_text  # noqa: E402
from .api import Report, Scanner, scan, scan_text, scan_html, filter_documents, iter_records  # noqa: E402
from .sanitize import clean_text, spotlight  # noqa: E402

__all__ = ["scan", "scan_text", "scan_html", "filter_documents", "clean_text", "spotlight", "Scanner", "Options",
           "Report", "Result", "Hit", "score_text", "iter_records", "__version__"]
