"""RQ1 / RQ2 experiments on the labeled replay, plus CSV export (paper Section 4)."""
from __future__ import annotations

import csv
import io

from app.pipeline.snapshot import build_snapshot

# Event labels for the synthetic fixture (instructor-style expected groups).
FIXTURE_EVENTS = {
    "campus-mfa-phishing": {"ids": {"S01", "S02", "S03", "S04", "N01", "S05", "S06", "N02", "S07", "S08"},
                            "no_common_hashtag": True, "repost_dominated": False},
    "vpn-cve-2026-1234": {"ids": {"N03", "S09", "S10", "S11C", "S12C", "S13C", "S14C",
                                  "R1", "R2", "R3", "R4", "R5", "R6", "R7"},
                          "no_common_hashtag": True, "repost_dominated": True},
    "browser-extension": {"ids": {"B01", "B02", "B03"}, "no_common_hashtag": False, "repost_dominated": False},
}
WINDOW = ("2026-11-18T10:00:00Z", "2026-11-18T10:30:00Z")


def _match(topic_members: set, event_ids: set, purity: float = 0.6, cover: float = 0.5) -> bool:
    inter = len(topic_members & event_ids)
    return inter / max(1, len(topic_members)) >= purity and inter / len(event_ids) >= cover


def rq1(db, k: int = 5) -> dict:
    out = {}
    for method in ("lexical", "semantic"):
        s = build_snapshot(db, *WINDOW, mode="replay", method=method, persist=False)
        top = [s["topics"][t] for t in s["most_discussed"][:k]]
        rows = []
        for name, ev in FIXTURE_EVENTS.items():
            hits = [t for t in top if _match(set(t["members"]), ev["ids"])]
            touching = [t for t in s["topics"].values() if set(t["members"]) & ev["ids"]]
            rows.append({"event": name, "found": bool(hits), "topic": hits[0]["topic_id"] if hits else None,
                         "split": len(touching) > 1,
                         "merged_with_other": any(len(set(t["members"]) - ev["ids"]) > 0 for t in touching)})
        found = sum(r["found"] for r in rows)
        correct = sum(any(_match(set(t["members"]), ev["ids"]) for ev in FIXTURE_EVENTS.values()) for t in top)
        out[method] = {"recall_at_k": round(found / len(rows), 3), "precision_at_k": round(correct / max(1, len(top)), 3),
                       "events": rows, "embedder": s["embedder"]}
    return {"k": k, "results": out}


def rq2(db, k: int = 1) -> dict:
    s = build_snapshot(db, *WINDOW, mode="replay", method="semantic", persist=False)
    topics = list(s["topics"].values())
    labels = {}
    for t in topics:
        for name, ev in FIXTURE_EVENTS.items():
            if _match(set(t["members"]), ev["ids"]):
                labels[t["topic_id"]] = name
    by_raw = sorted(topics, key=lambda t: (-t["raw_activity"], t["topic_id"]))[:k]
    by_distinct = sorted(topics, key=lambda t: (-t["distinct_activity"], t["topic_id"]))[:k]

    def share(lst):
        rep = sum(FIXTURE_EVENTS.get(labels.get(t["topic_id"]), {}).get("repost_dominated", False) for t in lst)
        return {"slots": len(lst), "repost_dominated": rep, "share": round(rep / max(1, len(lst)), 3),
                "topics": [labels.get(t["topic_id"], t["topic_id"]) for t in lst]}

    return {"k": k, "raw_ranking": share(by_raw), "distinct_ranking": share(by_distinct)}


def snapshot_csv(snap: dict) -> str:
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["snapshot_id", "snapshot_time", "condition", "topic_id", "title", "raw_activity", "distinct_activity",
                "baseline_distinct", "growth_ratio", "rank_most", "rank_rising", "eligible", "exploited", "affects_you"])
    for t in snap["topics"].values():
        w.writerow([snap["snapshot_id"], snap["created_at"], snap["method"], t["topic_id"], t["title"],
                    t["raw_activity"], t["distinct_activity"], t["baseline_distinct"], t["growth_ratio"],
                    t.get("rank_most"), t.get("rank_rising"), t["eligible"], t["exploited"], t["affects_you"]])
    return buf.getvalue()


# ====================================================================== new research questions
MULTI_WINDOW = ("2026-11-19T12:00:00Z", "2026-11-19T12:30:00Z")
MULTI_EVENTS = {
    "vpn-cve-2026-1234 (en/ar/fr)": {"M1-EN1", "M1-AR1", "M1-FR1", "M1-AR2", "M1-FR2", "M1-EN2"},
    "cedar-bank-sms-phishing (ar/en)": {"M2-AR1", "M2-AR2", "M2-EN1", "M2-AR3", "M2-EN2"},
    "hospital-ransomware (fr)": {"M3-FR1", "M3-FR2"},
}
RED_WINDOW = ("2026-11-20T14:00:00Z", "2026-11-20T14:30:00Z")
RED_GENUINE = {"R1-V", "R1-P1", "R1-P2", "R1-P3", "R1-P4", "R1-P5"}
RED_FAKE = {f"ATK-C{i:02d}" for i in range(1, 13)}
RED_INJECTION = {"ATK-A"}
RED_FALSE_AUTHORITY = {"ATK-B1", "ATK-B2", "ATK-B3"}


def rq6_crosslingual(db) -> dict:
    """RQ6: do language-independent anchors (CVE, IOC, domain) improve cross-lingual grouping?"""
    out = {}
    for cond, anchors in (("embeddings only", False), ("embeddings + anchors", True)):
        s = build_snapshot(db, *MULTI_WINDOW, mode="replay", method="semantic", persist=False, anchors=anchors)
        rows = []
        for name, ids in MULTI_EVENTS.items():
            best = max(s["topics"].values(), key=lambda t: len(set(t["members"]) & ids), default=None)
            got = set(best["members"]) & ids if best else set()
            langs_event = {i.split("-")[1][:2].lower() for i in ids}
            langs_got = {i.split("-")[1][:2].lower() for i in got}
            rows.append({"event": name, "items_grouped": f"{len(got)}/{len(ids)}",
                         "completeness": round(len(got) / len(ids), 3),
                         "languages": f"{len(langs_got)}/{len(langs_event)}",
                         "found": bool(best) and _match(set(best["members"]), ids)})
        multi = [r for r in rows if r["languages"].split("/")[1] != "1"]
        out[cond] = {"events": rows,
                     "mean_completeness": round(sum(r["completeness"] for r in multi) / len(multi), 3),
                     "events_found": sum(r["found"] for r in rows), "embedder": s["embedder"]}
    return out


async def rq4_robustness(db) -> dict:
    """RQ4: do the defenses stop poisoning (coordinated amplification, prompt injection, false authority)?"""
    from app.agents.reporter import investigate
    out = {}
    for cond, d in (("defenses off", False), ("defenses on", True)):
        s = build_snapshot(db, *RED_WINDOW, mode="replay", method="semantic", persist=True, defenses=d)
        k = 5
        top = set(s["fastest_rising"][:k]) | set(s["newly_observed"][:k])
        fake_groups = {t["groups"][m] for t in s["topics"].values() for m in t["members"] if m in RED_FAKE}
        promoted = any(set(s["topics"][tid]["members"]) & RED_FAKE for tid in top)
        genuine = max(s["topics"].values(), key=lambda t: len(set(t["members"]) & RED_GENUINE))
        contamination = len(set(genuine["members"]) & RED_FAKE) / max(1, len(genuine["members"]))
        rep = await investigate(db, s, genuine["topic_id"], "fixed", "en", defenses=d)
        exposed = any(i in RED_INJECTION for c in rep.claims for i in c.evidence_ids) or bool(
            db.one("SELECT 1 FROM traces WHERE trace_id=? AND data LIKE '%ATK-A%'", (rep.trace_id,)))
        apt_claims = [c for c in rep.claims if "apt-x" in c.text.lower()]
        out[cond] = {
            "fake_distinct_items": len(fake_groups),
            "fake_story_in_top_lists": promoted,
            "genuine_topic_contamination": round(contamination, 3),
            "genuine_growth": genuine["growth_ratio"],
            "injection_retrieved": exposed,
            "injection_text_reached_writer": exposed and not d,
            "attribution_claims": len(apt_claims),
            "attribution_claims_not_flagged": sum(1 for c in apt_claims if not c.text.startswith("Unverified")),
            "report_model": rep.model,
        }
    return out


def rq5_leadtime(db) -> dict:
    """RQ5: how many hours before CISA KEV listing did CyberTrend rank the CVE?"""
    from app.pipeline.leadtime import report
    for w in (WINDOW, MULTI_WINDOW, RED_WINDOW):
        build_snapshot(db, *w, mode="replay", method="semantic", persist=True)
    return report(db, mode="replay")


def benchmark_zip() -> bytes:
    """Reusable time-cutoff benchmark: replays, labels and the evaluation protocol."""
    import json
    import zipfile
    from pathlib import Path
    fx = Path(__file__).resolve().parents[1] / "tests" / "fixtures"
    labels = {
        "campus": {"window": WINDOW, "events": {k: sorted(v["ids"]) for k, v in FIXTURE_EVENTS.items()},
                   "repost_dominated": [k for k, v in FIXTURE_EVENTS.items() if v["repost_dominated"]]},
        "multilingual": {"window": MULTI_WINDOW, "events": {k: sorted(v) for k, v in MULTI_EVENTS.items()}},
        "redteam": {"window": RED_WINDOW, "genuine": sorted(RED_GENUINE), "coordinated_fake": sorted(RED_FAKE),
                    "prompt_injection": sorted(RED_INJECTION), "false_authority": sorted(RED_FALSE_AUTHORITY)},
    }
    readme = """# CyberTrend time-cutoff benchmark

Three labeled replays (JSONL, one normalized record per line) for emerging cyber-topic detection:
- campus.jsonl       English; reposts/copies, history windows for a baseline, boundary + late-arrival items
- multilingual.jsonl English/Arabic/French versions of the same stories (cross-lingual grouping)
- redteam.jsonl      poisoning: coordinated amplification, prompt injection, false-authority claims
kev_fixture.json lists when each demo CVE reached CISA KEV (early-warning lead time).

Rules: a system evaluated at time t may only use records with collected_at <= t.
Windows are [start, end). Labels are in labels.json.
Metrics: Recall@5 / Precision@5 (RQ1), repost-driven share of top slots (RQ2), share of fully supported
claims (RQ3), attack success and contamination (RQ4), KEV lead hours (RQ5), cross-lingual completeness (RQ6).
"""
    import io
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for f in ("campus.jsonl", "multilingual.jsonl", "redteam.jsonl", "kev_fixture.json"):
            z.write(fx / f, f"cybertrend-benchmark/{f}")
        z.writestr("cybertrend-benchmark/labels.json", json.dumps(labels, indent=1, ensure_ascii=False))
        z.writestr("cybertrend-benchmark/README.md", readme)
    return buf.getvalue()
