"""Early-warning lead time: how long before CISA added a CVE to KEV did CyberTrend first rank it?

For every CVE that appears in a top-ranked topic we keep:
  first_mention_at : earliest collected item that mentions the CVE
  first_ranked_at  : snapshot cutoff when a topic carrying the CVE first entered a top list
  kev_added        : CISA KEV dateAdded (start of that day, UTC — a conservative choice)
lead_hours = kev_added - first_ranked_at   (positive = CyberTrend was earlier)
"""
from __future__ import annotations

import json
import statistics
from datetime import datetime, timezone

from app.config import settings

SCHEMA = """CREATE TABLE IF NOT EXISTS leadtime (
  cve TEXT PRIMARY KEY, first_mention_at TEXT, first_ranked_at TEXT, topic_id TEXT, list TEXT, mode TEXT, title TEXT
)"""


def _ensure(db):
    db.x(SCHEMA)


def record_rankings(db, snap: dict) -> None:
    _ensure(db)
    if not snap["settings"].get("defenses", True) or snap["method"] != "semantic":
        return  # only the production configuration counts for early warning
    k = settings.top_k
    lists = {"fastest_rising": snap["fastest_rising"][:k], "most_discussed": snap["most_discussed"][:k],
             "newly_observed": snap["newly_observed"][:k]}
    for name, ids in lists.items():
        for tid in ids:
            t = snap["topics"][tid]
            if t.get("coordinated") and t["distinct_activity"] <= 2:
                continue
            for cve in t.get("cves", []):
                first = db.one("""SELECT MIN(i.published_at) m FROM enrich e JOIN items i ON i.id=e.item_id
                                  WHERE e.cves LIKE ? AND i.collected_at<=?""", (f'%"{cve}"%', snap["cutoff"]))
                db.x("""INSERT INTO leadtime VALUES (?,?,?,?,?,?,?) ON CONFLICT(cve) DO UPDATE SET
                        first_ranked_at=MIN(first_ranked_at, excluded.first_ranked_at),
                        first_mention_at=MIN(COALESCE(first_mention_at, excluded.first_mention_at), excluded.first_mention_at)""",
                     (cve, first["m"] if first else None, snap["cutoff"], tid, name, snap["mode"], t["title"][:160]))


def _dt(s):
    return datetime.fromisoformat(s.replace("Z", "+00:00")) if s else None


def report(db, mode: str | None = None) -> dict:
    _ensure(db)
    rows = db.q("SELECT * FROM leadtime" + (" WHERE mode=?" if mode else ""), (mode,) if mode else ())
    out = []
    for r in rows:
        kev = db.one("SELECT data FROM kev WHERE cve=?", (r["cve"],))
        added = json.loads(kev["data"]).get("dateAdded") if kev else None
        kev_dt = datetime.fromisoformat(added).replace(tzinfo=timezone.utc) if added else None
        ranked = _dt(r["first_ranked_at"])
        lead = round((kev_dt - ranked).total_seconds() / 3600, 1) if kev_dt and ranked else None
        out.append({"cve": r["cve"], "title": r["title"], "topic_id": r["topic_id"], "list": r["list"],
                    "first_mention_at": r["first_mention_at"], "first_ranked_at": r["first_ranked_at"],
                    "kev_added": added, "lead_hours": lead, "in_kev": bool(kev)})
    leads = [o["lead_hours"] for o in out if o["lead_hours"] is not None]
    out.sort(key=lambda o: (o["lead_hours"] is None, -(o["lead_hours"] or 0)))
    return {
        "cves_ranked": len(out), "in_kev": sum(o["in_kev"] for o in out),
        "earlier_than_kev": sum(1 for x in leads if x > 0),
        "ranked_not_in_kev": sum(1 for o in out if not o["in_kev"]),
        "median_lead_hours": statistics.median(leads) if leads else None,
        "rows": out,
    }
