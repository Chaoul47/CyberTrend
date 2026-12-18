"""Bluesky Jetstream collector (WebSocket). Posts + native reposts, cursor checkpoints, backoff, coverage gaps."""
from __future__ import annotations

import asyncio
import json
import logging
from datetime import datetime, timezone

import websockets

from app.collectors.base import clean_text, find_urls, guess_lang, ingest, item_id, in_scope, normalize_url
from app.config import SECURITY_SCOPE_TERMS
from app.models import Record, iso, utcnow

log = logging.getLogger("collector.jetstream")
SID = "bluesky"


def _links(record: dict) -> list[str]:
    urls = []
    for f in record.get("facets") or []:
        for feat in f.get("features") or []:
            if feat.get("uri"):
                urls.append(feat["uri"])
    ext = (record.get("embed") or {}).get("external") or {}
    if ext.get("uri"):
        urls.append(ext["uri"])
    urls += find_urls(record.get("text", ""))
    return list(dict.fromkeys(normalize_url(u) for u in urls if u))[:10]


def parse_event(msg: dict, db) -> Record | None:
    """Map one Jetstream message (classic or v2 shape) to a Record. Returns None if out of scope."""
    commit = msg.get("commit") or msg
    op = commit.get("operation")
    coll = commit.get("collection")
    did = msg.get("did")
    rkey = commit.get("rkey")
    if not (op and coll and did and rkey):
        return None
    ext = f"at://{did}/{coll}/{rkey}"
    cursor = str(msg.get("seq") or msg.get("time_us") or "")
    rec = commit.get("record") or {}
    if op == "delete":
        if not db.one("SELECT 1 FROM items WHERE source=? AND external_id=?", (SID, ext)):
            return None
        return Record(id=item_id(SID, ext), source=SID, external_id=ext, version=cursor, operation="delete",
                      published_at=utcnow())
    created = rec.get("createdAt") or iso(utcnow())
    if coll == "app.bsky.feed.repost":
        parent = ((rec.get("subject") or {}).get("uri"))
        if not parent or not db.one("SELECT 1 FROM items WHERE source=? AND external_id=?", (SID, parent)):
            return None  # only count reposts of posts we track
        return Record(id=item_id(SID, ext), source=SID, external_id=ext, version=cursor or "1", operation=op,
                      kind="repost", published_at=created, collected_at=utcnow(), parent_id=parent, author=did)
    text = clean_text(rec.get("text", ""))
    if not in_scope(text, SECURITY_SCOPE_TERMS):
        return None
    langs = rec.get("langs") or []
    return Record(
        id=item_id(SID, ext), source=SID, external_id=ext, version=cursor or "1", operation=op, kind="post",
        language=guess_lang(text, langs[0][:2] if langs else None), published_at=created, collected_at=utcnow(),
        text=text, linked_urls=_links(rec), author=did,
        canonical_url=f"https://bsky.app/profile/{did}/post/{rkey}",
    )


async def run_jetstream(db, url: str, stop: asyncio.Event) -> None:
    db.ensure_source(SID, "Bluesky (Jetstream)", "jetstream", url, "multi")
    backoff = 1
    while not stop.is_set():
        src = db.source(SID) or {}
        cursor = src.get("cursor")
        full = url + (f"&cursor={cursor}" if cursor else "")
        disconnected_at = src.get("last_success")
        try:
            db.update_source(SID, status="connecting", last_attempt=iso(utcnow()))
            async with websockets.connect(full, subprotocols=["xrpc.v1.json"], open_timeout=20,
                                          ping_interval=20, max_size=2**22) as ws:
                db.update_source(SID, status="ok", last_error=None)
                backoff = 1
                n = 0
                async for raw in ws:
                    if stop.is_set():
                        break
                    msg = json.loads(raw)
                    c = msg.get("seq") or msg.get("time_us")
                    rec = parse_event(msg, db)
                    if rec:
                        ingest(db, rec)  # store first ...
                    if c:
                        n += 1
                        if n % 50 == 0 or rec:  # ... then checkpoint
                            t_us = msg.get("time_us")
                            lag = (utcnow() - datetime.fromtimestamp(t_us / 1e6, tz=timezone.utc)).total_seconds() if t_us else None
                            db.update_source(SID, cursor=str(c), last_success=iso(utcnow()), lag_seconds=lag,
                                             items_count=db.one("SELECT COUNT(*) c FROM items WHERE source=?", (SID,))["c"])
        except Exception as ex:
            log.warning("jetstream error: %s", ex)
            db.update_source(SID, status="reconnecting", last_error=str(ex)[:300])
            if not cursor and disconnected_at:
                db.add_gap(SID, disconnected_at, iso(utcnow()), "no cursor to resume from")
            try:
                await asyncio.wait_for(stop.wait(), timeout=backoff)
            except asyncio.TimeoutError:
                pass
            backoff = min(backoff * 2, 120)
