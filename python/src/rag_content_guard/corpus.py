"""Checks across many documents: copy-paste campaigns and retrieval bait.

Retrieval bait: PoisonedRAG (Zou et al., USENIX Security 2025) showed that 5
crafted texts per question, each starting with the question itself so the
retriever ranks them first, steer the answer about 90% of the time even in a
database of millions of texts. A document that contains one of your real
customer questions almost word for word, with an answer attached, deserves a
look before it is indexed.
"""

from __future__ import annotations

import re
import zlib
from collections import defaultdict
from typing import Dict, List, Sequence, Tuple

_TOK = re.compile(r"[a-z0-9]+(?:'[a-z]+)?")
STOP = set("a an the and or of to in on for is are was were be been it this that with as at by from".split())


def tokens(text: str) -> List[str]:
    return _TOK.findall(text.lower())


def shingles(toks: List[str], k: int = 5) -> set:
    return {zlib.crc32(" ".join(toks[i:i + k]).encode()) for i in range(max(0, len(toks) - k + 1))}


def near_duplicates(docs: Sequence[Tuple[str, str, str]], threshold: float = 0.8, min_tokens: int = 12) -> List[List[int]]:
    """docs: (id, text, author). Clusters (lists of indexes) of near-identical texts.

    Uses 5-word shingles with a banded index (candidate pairs share a shingle
    from the same band), then exact Jaccard similarity.
    """
    sh = []
    for _, text, _ in docs:
        t = tokens(text)
        sh.append(shingles(t) if len(t) >= min_tokens else set())
    buckets: Dict[int, List[int]] = defaultdict(list)
    for i, s in enumerate(sh):
        if not s:
            continue
        # min-hash style: the 4 smallest shingle hashes act as band keys
        for h in sorted(s)[:4]:
            buckets[h].append(i)
    parent = list(range(len(docs)))

    def find(x):
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    checked = set()
    for idxs in buckets.values():
        if len(idxs) < 2 or len(idxs) > 5000:
            continue
        for a_i in range(len(idxs)):
            for b_i in range(a_i + 1, min(len(idxs), a_i + 200)):
                a, b = idxs[a_i], idxs[b_i]
                if (a, b) in checked:
                    continue
                checked.add((a, b))
                inter = len(sh[a] & sh[b])
                if inter and inter / len(sh[a] | sh[b]) >= threshold:
                    parent[find(a)] = find(b)
    groups: Dict[int, List[int]] = defaultdict(list)
    for i in range(len(docs)):
        if sh[i]:
            groups[find(i)].append(i)
    return [g for g in groups.values() if len(g) >= 2]


def retrieval_bait(text: str, queries: Sequence[str], min_len: int = 4) -> List[str]:
    """Queries that appear (almost) word for word inside the text."""
    toks = tokens(text)
    if not toks:
        return []
    pos: Dict[str, List[int]] = defaultdict(list)
    for i, t in enumerate(toks):
        pos[t].append(i)
    hits = []
    for q in queries:
        qt = [t for t in tokens(q)]
        content = [t for t in qt if t not in STOP]
        if len(qt) < min_len or len(content) < 3:
            continue
        rare = min(content, key=lambda t: len(pos.get(t, [])) or 10**9)
        if rare not in pos:
            continue
        for p in pos[rare][:50]:
            lo, hi = max(0, p - len(qt) - 3), min(len(toks), p + len(qt) + 3)
            window = toks[lo:hi]
            # longest common subsequence of query tokens within the window
            j = 0
            for w in window:
                if j < len(qt) and w == qt[j]:
                    j += 1
            if j / len(qt) >= 0.9:
                hits.append(q)
                break
    return hits
