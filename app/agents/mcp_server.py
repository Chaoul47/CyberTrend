"""MCP server with READ-ONLY evidence tools for the Reporter agent.

The agent sees each tool's name + description and decides which to call.
The orchestrator always injects `cutoff` and `snapshot_id`, so the agent cannot read the future
or reach outside the collected data. No tool makes outside network requests.

Run standalone (e.g. for Claude Desktop or another MCP client):
    python -m app.agents.mcp_server
"""
from __future__ import annotations

import json
import os
import re
from typing import Optional

from mcp.server.mcpserver import MCPServer

from app.collectors.base import item_id
from app.config import settings
from app.storage.db import DB

server = MCPServer("cybertrend-evidence")
_db: Optional[DB] = None


def db() -> DB:
    global _db
    if _db is None:
        _db = DB(os.environ.get("CT_DB_PATH", str(settings.db_path)))
    return _db


def _snap(snapshot_id: str) -> dict:
    r = db().one("SELECT data FROM snapshots WHERE id=?", (snapshot_id,))
    if not r:
        raise ValueError("unknown snapshot")
    return json.loads(r["data"])


def _rec(it: dict) -> dict:
    return {"id": it["id"], "source": it["source"], "kind": it["kind"], "published_at": it["published_at"],
            "language": it.get("language"), "title": it.get("title") or "",
            "text": (it.get("text") or "")[:500], "url": it.get("canonical_url"),
            "repost_of": it.get("parent_id")}


def _visible(items: list[dict], cutoff: str) -> list[dict]:
    return [i for i in items if i and i["collected_at"] <= cutoff and not i.get("deleted")]


@server.tool()
def get_timeline(topic_id: str, snapshot_id: str = "", cutoff: str = "") -> dict:
    """Show when discussion of a topic increased: item counts per time bucket and which items arrived when."""
    s = _snap(snapshot_id)
    t = s["topics"][topic_id]
    items = sorted(_visible(db().items_by_ids(t["members"]), cutoff), key=lambda x: x["published_at"])
    return {"topic_id": topic_id, "window": [s["window_start"], s["window_end"]], "timeline": t["timeline"],
            "arrivals": [{"id": i["id"], "at": i["published_at"], "kind": i["kind"]} for i in items]}


@server.tool()
def representative_items(topic_id: str, limit: int = 4, snapshot_id: str = "", cutoff: str = "") -> dict:
    """Get example items from DIFFERENT content groups of a topic (one per group, origins first)."""
    s = _snap(snapshot_id)
    t = s["topics"][topic_id]
    groups = list(dict.fromkeys(t["groups"].values()))
    origins = set(t.get("origins", []))
    groups.sort(key=lambda g: (g not in origins, g))
    items = _visible(db().items_by_ids(groups), cutoff)
    by = {i["id"]: i for i in items}
    out = [_rec(by[g]) for g in groups if g in by][: max(1, min(limit, 8))]
    return {"topic_id": topic_id, "items": out}


@server.tool()
def trace_origins(item_ids: list[str], snapshot_id: str = "", cutoff: str = "") -> dict:
    """Trace reposts and copies back to the original post or notice they repeat."""
    s = _snap(snapshot_id)
    gmap = {}
    for t in s["topics"].values():
        gmap.update(t["groups"])
    out = []
    for iid in item_ids[:8]:
        g = gmap.get(iid, iid)
        origin = db().item(g)
        if origin and origin["collected_at"] <= cutoff:
            out.append({"item": iid, "origin": _rec(origin), "is_copy_or_repost": g != iid})
    return {"traces": out}


@server.tool()
def search_collected_sources(query: str, limit: int = 4, cutoff: str = "") -> dict:
    """Search ALL collected articles, notices and posts (stored before the cutoff) for more evidence, e.g. other organizations' notices."""
    words = [w for w in re.findall(r"[\w؀-ۿ-]{3,}", query.lower())][:8]
    if not words:
        return {"items": []}
    where = " OR ".join(["lower(title) LIKE ? OR lower(text) LIKE ?"] * len(words))
    args = [a for w in words for a in (f"%{w}%", f"%{w}%")]
    rows = db().q(f"SELECT * FROM items WHERE deleted=0 AND kind!='repost' AND collected_at<=? AND ({where}) "
                  f"ORDER BY published_at DESC LIMIT 200", [cutoff] + args)
    scored = []
    for r in rows:
        d = db()._item(r)
        blob = f"{d.get('title') or ''} {d.get('text') or ''}".lower()
        score = sum(w in blob for w in words) + (0.5 if d["kind"] in ("article", "advisory") else 0)
        scored.append((score, d["published_at"], d))
    scored.sort(key=lambda x: (-x[0], x[1]))
    return {"items": [_rec(d) for _, _, d in scored[: max(1, min(limit, 8))]]}


@server.tool()
def read_full_article(item_id: str, cutoff: str = "") -> dict:
    """Read the FULL text of one collected article or notice (fetched earlier by the collector with Scrapling). Use it when a summary is too short to support a claim."""
    it = db().item(item_id)
    if not it or it["collected_at"] > cutoff or it.get("deleted"):
        return {"error": "not available before cutoff"}
    rec = _rec(it)
    rec["text"] = (it.get("text") or "")[:4000]
    rec["full_text"] = str(it.get("version", "")).startswith("full:1")
    return {"items": [rec]}


@server.tool()
def lookup_cve(cve_id: str, cutoff: str = "") -> dict:
    """Look up a CVE in the CISA Known Exploited Vulnerabilities list (local copy): vendor, product, required action, due date."""
    r = db().one("SELECT data FROM kev WHERE cve=?", (cve_id.upper(),))
    if not r:
        return {"cve": cve_id.upper(), "in_kev": False}
    d = json.loads(r["data"])
    if cutoff and (d.get("dateAdded") or "9999") > cutoff[:10]:
        return {"cve": cve_id.upper(), "in_kev": False, "note": "not on the KEV list at the cutoff time"}
    return {"cve": cve_id.upper(), "in_kev": True, "vendor": d.get("vendorProject"), "product": d.get("product"),
            "name": d.get("vulnerabilityName"), "action": d.get("requiredAction"), "due": d.get("dueDate"),
            "ransomware": d.get("knownRansomwareCampaignUse"), "id": item_id("cisa-kev", cve_id.upper())}


if __name__ == "__main__":
    server.run("stdio")
