"""Discover -> track -> count -> baseline -> rank, for one time window. Stores an immutable snapshot."""
from __future__ import annotations

import json
import math
import re
import statistics
from collections import Counter, defaultdict
from datetime import timedelta
from typing import Optional

import numpy as np
from sklearn.cluster import DBSCAN

from app.config import OFFICIAL_DOMAINS, OFFICIAL_SOURCES, settings
from app.models import iso, to_utc, utcnow
from app.pipeline import embed
from app.pipeline.dedupe import assign_groups, detect_coordinated, tokens
from app.pipeline.enrich import topic_enrichment

STOP = set("""a an the and or of to in on for with by at from is are was were be been this that these those it its as
into about after over new now just than then they them their our your you we he she his her not no do does did can
could will would should may might also more most other some such via amp http https www com rt get got one two le la
les des une est pour dans sur avec et du au aux en par qui que في من على إلى عن مع هذا هذه""".split())
HASHTAG = re.compile(r"#([\w؀-ۿ]+)")


def _text(it: dict) -> str:
    t = (it.get("title") or "").strip()
    x = (it.get("text") or "").strip()
    return f"{t}. {x}" if t and t not in x else (x or t)


def _features(it: dict) -> set[str]:
    txt = _text(it)
    feats = {"#" + h.lower() for h in HASHTAG.findall(txt)}
    toks = [t for t in re.findall(r"[\w؀-ۿ][\w؀-ۿ-]+", txt.lower()) if t not in STOP and len(t) > 2]
    feats |= {f"{a} {b}" for a, b in zip(toks, toks[1:])}
    return feats


# ------------------------------------------------------------------ discovery
def rep_anchors(db, reps: list[dict]) -> list[set[str]]:
    """Language-independent anchors: CVE IDs, IPs, suspicious domains, hashes."""
    out = []
    for r in reps:
        row = db.one("SELECT cves, iocs FROM enrich WHERE item_id=?", (r["id"],))
        a: set[str] = set()
        if row:
            a.update(json.loads(row["cves"] or "[]"))
            for k, v in json.loads(row["iocs"] or "{}").items():
                a.update(f"{k}:{x}" for x in v)
        out.append(a)
    return out


def discover_semantic(reps: list[dict], vecs: np.ndarray, anchors: Optional[list[set[str]]] = None) -> list[int]:
    """DBSCAN on cosine distance. Items that share a rare anchor (same CVE, IP, domain or hash) are pulled
    together, which links the same story across English, Arabic and French even when wording differs."""
    if len(reps) < 2:
        return [-1] * len(reps)
    eps = settings.dbscan_eps if embed.backend() != "tfidf" else 0.88
    n = len(reps)
    if not anchors or n > 4000:
        return DBSCAN(eps=eps, min_samples=settings.dbscan_min_samples, metric="cosine").fit_predict(vecs).tolist()
    D = np.clip(1.0 - vecs @ vecs.T, 0.0, 2.0)
    df = Counter(a for s in anchors for a in s)
    # CVE IDs are always specific; IPs/domains/hashes only when not shared by a large part of the window
    rare = {a for a, c in df.items() if c >= 2 and (a.startswith("CVE-") or c <= max(10, 0.2 * n))}
    idx: dict[str, list[int]] = defaultdict(list)
    for i, s in enumerate(anchors):
        for a in s & rare:
            idx[a].append(i)
    for members in idx.values():
        for i in members:
            for j in members:
                if i != j:
                    D[i, j] = min(D[i, j], 0.15)
    np.fill_diagonal(D, 0.0)
    return DBSCAN(eps=eps, min_samples=settings.dbscan_min_samples, metric="precomputed").fit_predict(D).tolist()


def trust_tier(it: dict) -> str:
    if it["source"] in OFFICIAL_SOURCES or it["kind"] == "advisory":
        return "official"
    url = (it.get("canonical_url") or "").lower()
    if it["kind"] == "article" and any(d in url for d in OFFICIAL_DOMAINS):
        return "official"
    return "press" if it["kind"] == "article" else "community"


def discover_lexical(reps: list[dict]) -> list[int]:
    """Baseline: reps that share a hashtag or a recurring phrase join one topic (union-find)."""
    n = len(reps)
    feats = [_features(r) for r in reps]
    df = Counter(f for fs in feats for f in fs)
    cap = max(3, int(0.3 * n))
    parent = list(range(n))

    def find(i):
        while parent[i] != i:
            parent[i] = parent[parent[i]]
            i = parent[i]
        return i

    owner: dict[str, int] = {}
    for i, fs in enumerate(feats):
        for f in fs:
            if 2 <= df[f] <= cap:
                if f in owner:
                    parent[find(i)] = find(owner[f])
                else:
                    owner[f] = i
    roots = Counter(find(i) for i in range(n))
    ids = {r: k for k, r in enumerate(r for r, c in roots.items() if c >= 2)}
    return [ids.get(find(i), -1) for i in range(n)]


# ------------------------------------------------------------------ helpers
def _keywords(texts: list[str], all_df: Counter, n_docs: int, k: int = 6) -> list[str]:
    tf = Counter()
    for t in texts:
        tf.update({w for w in re.findall(r"[\w؀-ۿ][\w؀-ۿ-]+", t.lower())
                   if w not in STOP and len(w) > 2 and not w.startswith("http")})
    score = {w: c * math.log(1 + n_docs / (1 + all_df[w])) for w, c in tf.items() if c >= 1}
    return [w for w, _ in sorted(score.items(), key=lambda x: (-x[1], x[0]))[:k]]


def _next_topic_id(db) -> str:
    n = db.kv_get("topic_seq", 0) + 1
    db.kv_set("topic_seq", n)
    return f"T-{n:04d}"


def _match_topic(db, members: set[str], method: str, mode: str, used: set[str]) -> Optional[str]:
    rows = db.q("""SELECT ti.topic_id, ti.item_id FROM topic_items ti JOIN snapshots s ON s.id=ti.snapshot_id
                   WHERE s.method=? AND s.mode=? AND s.created_at >= ?""",
                (method, mode, iso(utcnow() - timedelta(days=30))))
    by_topic = defaultdict(set)
    for r in rows:
        by_topic[r["topic_id"]].add(r["item_id"])
    best, best_score = None, 0.0
    for tid, its in by_topic.items():
        if tid in used:
            continue
        ov = len(its & members)
        if ov == 0:
            continue
        score = ov / min(len(its), len(members))
        if score > best_score:
            best, best_score = tid, score
    return best if best_score >= 0.3 else None


def _window_groups(db, start: str, end: str, cutoff: Optional[str], defenses: bool = True):
    items = db.items_between(start, end, cutoff)
    lookup = lambda ext: (lambda r: db._item(r) if r else None)(db.one("SELECT * FROM items WHERE external_id=?", (ext,)))
    groups, pending = assign_groups(items, lookup)
    coordinated: set[str] = set()
    if defenses:
        groups, coordinated = detect_coordinated(items, groups)
    return items, groups, pending, coordinated


def _rep_items(db, items, groups) -> dict[str, dict]:
    by_id = {it["id"]: it for it in items}
    reps = {}
    for g in set(groups.values()):
        if g.startswith("pending:"):
            continue
        reps[g] = by_id.get(g) or db.item(g)
    return {g: r for g, r in reps.items() if r}


# ------------------------------------------------------------------ main
def build_snapshot(db, window_start: str, window_end: str, cutoff: Optional[str] = None,
                   method: str = "semantic", mode: str = "live", persist: bool = True,
                   baseline_windows: Optional[int] = None, min_distinct: Optional[int] = None,
                   anchors: Optional[bool] = None, defenses: Optional[bool] = None) -> dict:
    start, end = to_utc(window_start), to_utc(window_end)
    cutoff = cutoff or iso(min(end, utcnow()) if mode == "live" else end)
    min_distinct = settings.min_distinct if min_distinct is None else min_distinct
    nb = settings.baseline_windows if baseline_windows is None else baseline_windows
    anchors = settings.use_anchors if anchors is None else anchors
    defenses = settings.defenses if defenses is None else defenses

    items, groups, pending, coordinated = _window_groups(db, iso(start), iso(end), cutoff, defenses)
    reps = _rep_items(db, items, groups)
    gids = list(reps)
    rep_list = [reps[g] for g in gids]
    raw_by_group = Counter(g for g in groups.values() if not g.startswith("pending:"))

    # history windows (for the baseline), encoded in the same vector space as current reps
    length = end - start
    hist = []
    gaps = db.q("SELECT start, end FROM gaps")
    for w in range(1, nb + 1):
        ws, we = start - w * length, start - (w - 1) * length
        h_items, h_groups, _, _ = _window_groups(db, iso(ws), iso(we), cutoff, defenses)
        covered = bool(h_items) and not any(g["start"] < iso(we) and g["end"] > iso(ws) for g in gaps)
        h_reps = _rep_items(db, h_items, h_groups)
        hist.append({"start": iso(ws), "end": iso(we), "covered": covered, "reps": list(h_reps.values())})

    hist_reps = [r for h in hist for r in h["reps"]]
    vecs_all = embed.encode([_text(r) for r in rep_list + hist_reps]) if (rep_list or hist_reps) else np.zeros((0, 1))
    vecs = vecs_all[: len(rep_list)]
    hvecs = vecs_all[len(rep_list):]

    labels = (discover_semantic(rep_list, vecs, rep_anchors(db, rep_list) if anchors else None)
              if method == "semantic" else discover_lexical(rep_list))
    # a single origin with a burst of reposts/copies is still a topic (needed for "Most discussed")
    nxt = max(labels, default=-1) + 1
    for i, g in enumerate(gids):
        if labels[i] == -1 and raw_by_group[g] >= 3:
            labels[i] = nxt
            nxt += 1

    clusters = defaultdict(list)
    for i, lab in enumerate(labels):
        if lab >= 0:
            clusters[lab].append(i)

    all_df = Counter()
    for r in rep_list:
        all_df.update({w for w in re.findall(r"[\w؀-ۿ][\w؀-ۿ-]+", _text(r).lower())})

    topics = []
    used_ids: set[str] = set()
    for lab, idxs in clusters.items():
        cgids = {gids[i] for i in idxs}
        members = [it for it in items if groups[it["id"]] in cgids]
        if not members:
            continue
        mset = {m["id"] for m in members}
        tid = _match_topic(db, mset, method, mode, used_ids) if persist else None
        tid = tid or (_next_topic_id(db) if persist else f"tmp-{lab}")
        used_ids.add(tid)
        centroid = vecs[idxs].mean(axis=0)
        centroid /= (np.linalg.norm(centroid) or 1)
        reps_here = [rep_list[i] for i in idxs]
        articles = sorted([r for r in reps_here if r["kind"] in ("article", "advisory")], key=lambda r: r["published_at"])
        lead = articles[0] if articles else sorted(
            reps_here, key=lambda r: (-raw_by_group[r["id"]], r["published_at"]))[0]
        title = (lead.get("title") or lead.get("text") or "")[:120]
        texts = [_text(r) for r in reps_here]
        kws = _keywords(texts, all_df, len(rep_list))

        # timeline (12 buckets): raw items, and new distinct groups
        buckets = 12
        step = length / buckets
        raw_tl, dis_tl, seen = [0] * buckets, [0] * buckets, set()
        for m in sorted(members, key=lambda x: x["published_at"]):
            b = min(buckets - 1, int((to_utc(m["published_at"]) - start) / step))
            raw_tl[b] += 1
            if groups[m["id"]] not in seen:
                seen.add(groups[m["id"]])
                dis_tl[b] += 1

        topics.append({
            "topic_id": tid, "title": title, "keywords": kws, "_centroid": centroid, "_idxs": idxs,
            "raw_activity": len(members), "distinct_activity": len(cgids),
            "members": sorted(mset), "groups": {m["id"]: groups[m["id"]] for m in members},
            "origins": [r["id"] for r in articles],
            "sources": sorted({m["source"] for m in members}),
            "languages": dict(Counter(m.get("language") or "en" for m in members)),
            "reposts_or_copies": len(members) - len(cgids),
            "coordinated": bool(cgids & coordinated),
            "coordinated_items": sum(1 for m in members if groups[m["id"]] in coordinated),
            "trust": dict(Counter(trust_tier(r) for r in reps_here)),
            "timeline": {"raw": raw_tl, "distinct": dis_tl},
            "first_seen": min(m["published_at"] for m in members),
            "last_seen": max(m["published_at"] for m in members),
            **topic_enrichment(db, sorted(mset), texts, cutoff),
        })

    # baseline: distinct groups per earlier window that sit closest to each topic
    if topics and len(hvecs):
        # nearest-member similarity (more robust than the centroid for short posts)
        R = hvecs @ vecs.T
        sims = np.stack([R[:, t["_idxs"]].max(axis=1) for t in topics], axis=1)
        offset = 0
        per_topic = defaultdict(list)
        for h in hist:
            n = len(h["reps"])
            counts = Counter()
            for row in sims[offset: offset + n]:
                j = int(np.argmax(row))
                if row[j] >= (0.08 if embed.backend() == "tfidf" else settings.topic_match_sim):
                    counts[j] += 1
            offset += n
            if h["covered"]:
                for j in range(len(topics)):
                    per_topic[j].append(counts[j])
        for j, t in enumerate(topics):
            vals = per_topic.get(j, [])
            t["baseline_windows"] = vals
            t["baseline_distinct"] = float(statistics.median(vals)) if vals else None
    for t in topics:
        t.setdefault("baseline_windows", [])
        t.setdefault("baseline_distinct", None)
        b = t["baseline_distinct"]
        t["growth_ratio"] = round(t["distinct_activity"] / b, 2) if b else None
        t["eligible"] = t["distinct_activity"] >= min_distinct
        t["affects_you"] = bool(t["stack_hits"])
        t["exploited"] = bool(t["kev"])
        t.pop("_centroid")
        t.pop("_idxs", None)

    # with defenses on, a coordinated push is still shown (with a warning) but ranked after organic topics
    most = sorted(topics, key=lambda t: (defenses and t["coordinated"] and t["distinct_activity"] <= 2,
                                         -t["raw_activity"], -t["distinct_activity"], t["topic_id"]))
    rising = sorted([t for t in topics if t["eligible"] and t["growth_ratio"]],
                    key=lambda t: (-t["growth_ratio"], -t["distinct_activity"], t["topic_id"]))
    newly = sorted([t for t in topics if t["eligible"] and not t["growth_ratio"]],
                   key=lambda t: (-t["distinct_activity"], t["topic_id"]))
    for rank, t in enumerate(most, 1):
        t["rank_most"] = rank
    for rank, t in enumerate(rising, 1):
        t["rank_rising"] = rank

    import uuid
    snap_id = f"{mode}-{method}-{iso(end)}-{uuid.uuid4().hex[:8]}"
    snap = {
        "snapshot_id": snap_id, "mode": mode, "method": method, "embedder": embed.backend(),
        "window_start": iso(start), "window_end": iso(end), "cutoff": cutoff, "created_at": iso(utcnow()),
        "counts": {"items": len(items), "content_groups": len(raw_by_group), "pending": pending,
                   "topics": len(topics)},
        "settings": {"min_distinct": min_distinct, "baseline_windows": nb, "top_k": settings.top_k,
                     "anchors": anchors, "defenses": defenses},
        "coverage": {"history": [{"start": h["start"], "end": h["end"], "covered": h["covered"]} for h in hist],
                     "gaps": [dict(g) for g in db.q("SELECT * FROM gaps WHERE start < ? AND end > ?", (iso(end), iso(start)))]},
        "topics": {t["topic_id"]: t for t in topics},
        "most_discussed": [t["topic_id"] for t in most],
        "fastest_rising": [t["topic_id"] for t in rising],
        "newly_observed": [t["topic_id"] for t in newly],
    }
    if persist:
        from app.pipeline.leadtime import record_rankings
        record_rankings(db, snap)
        with db.tx() as c:
            c.execute("INSERT INTO snapshots VALUES (?,?,?,?,?,?,?)",
                      (snap_id, snap["created_at"], mode, method, snap["window_start"], snap["window_end"],
                       json.dumps(snap, ensure_ascii=False)))
            c.executemany("INSERT OR IGNORE INTO topic_items VALUES (?,?,?)",
                          [(snap_id, t["topic_id"], m) for t in topics for m in t["members"]])
            for t in topics:
                c.execute("""INSERT INTO topics (id, label, keywords, first_seen, last_seen, method) VALUES (?,?,?,?,?,?)
                             ON CONFLICT(id) DO UPDATE SET label=excluded.label, keywords=excluded.keywords,
                             last_seen=excluded.last_seen""",
                          (t["topic_id"], t["title"], json.dumps(t["keywords"], ensure_ascii=False),
                           t["first_seen"], t["last_seen"], method))
    return snap


def latest_snapshot(db, mode: Optional[str] = None) -> Optional[dict]:
    sql = "SELECT data FROM snapshots"
    args = []
    if mode:
        sql += " WHERE mode=?"
        args.append(mode)
    r = db.one(sql + " ORDER BY created_at DESC LIMIT 1", args)
    return json.loads(r["data"]) if r else None


def get_snapshot(db, snap_id: str) -> Optional[dict]:
    r = db.one("SELECT data FROM snapshots WHERE id=?", (snap_id,))
    return json.loads(r["data"]) if r else None
