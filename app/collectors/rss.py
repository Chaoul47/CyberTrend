"""RSS/Atom collector: HTTPX + feedparser, ETag/Last-Modified, health tracking."""
from __future__ import annotations

import asyncio
import logging
from datetime import datetime, timezone

import feedparser
import httpx

from app.collectors.base import clean_text, find_urls, guess_lang, ingest, item_id, normalize_url
from app.models import Record, iso, utcnow

log = logging.getLogger("collector.rss")
UA = "CyberTrend/1.0 (+research; contact: admin@localhost)"


def _entry_time(e) -> datetime:
    for k in ("published_parsed", "updated_parsed"):
        t = e.get(k)
        if t:
            return datetime(*t[:6], tzinfo=timezone.utc)
    return utcnow()


async def poll_feed(db, src: dict, client: httpx.AsyncClient) -> int:
    sid = src["id"]
    headers = {"User-Agent": UA}
    if src.get("etag"):
        headers["If-None-Match"] = src["etag"]
    if src.get("last_modified"):
        headers["If-Modified-Since"] = src["last_modified"]
    now = iso(utcnow())
    db.update_source(sid, last_attempt=now, status="polling")
    try:
        resp = await client.get(src["url"], headers=headers, timeout=30, follow_redirects=True)
        if resp.status_code == 304:
            db.update_source(sid, status="ok", last_success=now, last_error=None)
            return 0
        resp.raise_for_status()
        feed = feedparser.parse(resp.content)
        new = 0
        lags = []
        for e in feed.entries:
            link = normalize_url(e.get("link"))
            ext = e.get("id") or e.get("guid") or link
            if not ext:
                continue
            title = clean_text(e.get("title", ""))
            summary = clean_text(e.get("summary", ""))[:2000]
            pub = _entry_time(e)
            rec = Record(
                id=item_id(sid, ext), source=sid, external_id=ext,
                version=str(e.get("updated", "1")), kind="article",
                language=guess_lang(f"{title} {summary}", src.get("lang")),
                published_at=pub, collected_at=utcnow(), title=title, text=summary,
                canonical_url=link, linked_urls=[u for u in find_urls(e.get("summary", "")) if u != link][:10],
            )
            if ingest(db, rec):
                new += 1
                lags.append((rec.collected_at - pub).total_seconds())
        db.update_source(
            sid, status="ok", last_success=now, last_error=None,
            etag=resp.headers.get("ETag"), last_modified=resp.headers.get("Last-Modified"),
            items_count=(db.one("SELECT COUNT(*) c FROM items WHERE source=?", (sid,))["c"]),
            lag_seconds=(sorted(lags)[len(lags) // 2] if lags else src.get("lag_seconds")),
        )
        return new
    except Exception as ex:  # keep running; surface it in Source health
        log.warning("feed %s failed: %s", sid, ex)
        db.update_source(sid, status="error", last_error=str(ex)[:300])
        return 0


async def run_rss_loop(db, interval: int, stop: asyncio.Event) -> None:
    async with httpx.AsyncClient() as client:
        while not stop.is_set():
            feeds = [dict(r) for r in db.q("SELECT * FROM sources WHERE kind='rss' AND enabled=1")]
            await asyncio.gather(*(poll_feed(db, f, client) for f in feeds))
            try:
                await asyncio.wait_for(stop.wait(), timeout=interval)
            except asyncio.TimeoutError:
                pass
