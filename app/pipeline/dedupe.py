"""Two levels of duplicates.

Level 1 (same item delivered twice) is handled by the DB: same source+id+version is ignored.
Level 2 (repeated content) is handled here: native reposts and copies that repeat an origin's text
and link to it join the origin's content group. An original comment that shares a link but adds
its own words stays a separate group (distinct discussion).
"""
from __future__ import annotations

import re

from app.collectors.base import normalize_url

_URL = re.compile(r"https?://\S+")
_TOK = re.compile(r"[\w؀-ۿ]+", re.U)


def tokens(s: str) -> set[str]:
    return {t.lower() for t in _TOK.findall(_URL.sub(" ", s or "")) if len(t) > 1}


def jaccard(a: set, b: set) -> float:
    return len(a & b) / len(a | b) if a and b else 0.0


def assign_groups(items: list[dict], all_items_lookup) -> tuple[dict[str, str], int]:
    """Returns ({item_id: content_group_id}, pending_count).

    all_items_lookup(external_id) -> item dict or None (to resolve parents outside the window).
    """
    by_ext = {it["external_id"]: it for it in items}
    by_url = {}
    for it in items:
        if it.get("canonical_url"):
            by_url.setdefault(normalize_url(it["canonical_url"]), it)
    group: dict[str, str] = {}
    pending = 0

    def origin_of(it, depth=0) -> str:
        if it["id"] in group:
            return group[it["id"]]
        if depth > 5:
            return it["id"]
        if it["kind"] == "repost" and it.get("parent_id"):
            parent = by_ext.get(it["parent_id"]) or all_items_lookup(it["parent_id"])
            if parent:
                return origin_of(parent, depth + 1)
            return "pending:" + it["parent_id"]
        own = tokens(it.get("text") or "")
        for u in it.get("linked_urls") or []:
            target = by_url.get(normalize_url(u))
            if target and target["id"] != it["id"]:
                ref = tokens(target.get("title") or target.get("text") or "")
                if jaccard(own, ref) >= 0.75 or (own and own <= ref):
                    return origin_of(target, depth + 1)
        return it["id"]

    # exact/near-exact text copies among posts without links (copy-paste)
    seen_texts: list[tuple[set, str]] = []
    for it in sorted(items, key=lambda x: x["published_at"]):
        g = origin_of(it)
        if g == it["id"] and it["kind"] == "post":
            tk = tokens(it.get("text") or "")
            for prev_tk, prev_g in seen_texts:
                if len(tk) >= 5 and jaccard(tk, prev_tk) >= 0.9:
                    g = prev_g
                    break
            seen_texts.append((tk, g))
        if g.startswith("pending:"):
            pending += 1
        group[it["id"]] = g
    return group, pending


# ------------------------------------------------------------------ coordinated amplification (defense)
_NORM = re.compile(r"[^a-z\u0600-\u06ff ]+")


def _shingles(text: str, n: int = 3) -> set[str]:
    t = " ".join(_NORM.sub(" ", (text or "").lower()).split())
    return {t[i:i + n] for i in range(max(0, len(t) - n + 1))}


def detect_coordinated(items: list[dict], group: dict[str, str], sim: float = 0.45, min_size: int = 4,
                       span_minutes: int = 30) -> tuple[dict[str, str], set[str]]:
    """Find bursts of near-template posts from DIFFERENT accounts in a short time (bot/sockpuppet pushes).
    They are collapsed into one content group so they cannot fake 'distinct' activity.
    Returns (updated group map, set of coordinated group ids)."""
    from datetime import datetime
    cands = [it for it in items if it["kind"] == "post" and group.get(it["id"]) == it["id"]
             and len((it.get("text") or "")) >= 20]
    if len(cands) < min_size:
        return group, set()
    sh = [_shingles(it["text"]) for it in cands]
    parent = list(range(len(cands)))

    def find(i):
        while parent[i] != i:
            parent[i] = parent[parent[i]]
            i = parent[i]
        return i

    for i in range(len(cands)):
        for j in range(i + 1, len(cands)):
            if cands[i].get("author") and cands[i].get("author") == cands[j].get("author"):
                continue
            if jaccard(sh[i], sh[j]) >= sim:
                parent[find(j)] = find(i)
    comps: dict[int, list[int]] = {}
    for i in range(len(cands)):
        comps.setdefault(find(i), []).append(i)
    flagged = set()
    ts = lambda it: datetime.fromisoformat(it["published_at"].replace("Z", "+00:00"))
    for idxs in comps.values():
        if len(idxs) < min_size:
            continue
        members = sorted((cands[i] for i in idxs), key=lambda x: x["published_at"])
        if (ts(members[-1]) - ts(members[0])).total_seconds() > span_minutes * 60:
            continue
        if len({m.get("author") for m in members}) < min_size:
            continue
        root = members[0]["id"]
        remap = {m["id"]: root for m in members}
        for k, v in list(group.items()):  # also move copies that pointed at a member
            group[k] = remap.get(v, v)
        flagged.add(root)
    return group, flagged
