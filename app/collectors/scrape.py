"""Scrapling-powered collection (https://github.com/D4Vinci/Scrapling).

1) Full article text: RSS usually gives a short summary. We fetch the article page and pull out the
   main text, so grouping, CVE and IOC extraction work on the whole story.
2) Websites without RSS: list a news page, find article links (your CSS selector, or automatic),
   then read each article. Selectors are saved and re-found adaptively if the site layout changes.

Fetching uses Scrapling's browser-impersonating HTTP client (TLS fingerprint + real headers).
Optional: set CT_SCRAPE_STEALTH=1 and run `scrapling install` to allow a stealth browser fallback
for sites behind anti-bot pages.
"""
from __future__ import annotations

import asyncio
import logging
import os
import re
from datetime import datetime, timezone
from typing import Optional
from urllib.parse import urlparse

from app.collectors.base import clean_text, guess_lang, ingest, item_id, normalize_url
from app.config import settings
from app.models import Record, iso, utcnow

log = logging.getLogger("collector.scrape")
STEALTH = os.environ.get("CT_SCRAPE_STEALTH", "0") == "1"
CONCURRENCY = int(os.environ.get("CT_SCRAPE_CONCURRENCY", "3"))
PER_POLL = int(os.environ.get("CT_SCRAPE_PER_POLL", "15"))
MAX_TEXT = 12000

BODY_SELECTORS = [
    "[itemprop=articleBody]", "article .entry-content", "article .post-content", ".article-body", ".articlebody",
    ".article-content", ".post-body", ".entry-content", ".story-body", "article", "main", "#content", "body",
]
DATE_META = ["article:published_time", "og:published_time", "datePublished", "pubdate", "date", "dc.date"]
ARTICLE_PATH = re.compile(r"/(19|20)\d{2}/|/\d{5,}|/[a-z0-9؀-ۿ]+(?:-[a-z0-9؀-ۿ]+){3,}", re.I)


def available() -> bool:
    try:
        import scrapling.fetchers  # noqa: F401
        from curl_cffi import requests  # noqa: F401
        return True
    except Exception:
        return False


# ------------------------------------------------------------------ parsing (pure, testable offline)
def _selector(html: str, url: str):
    from scrapling.parser import Selector
    store = str(settings.data_dir / "scrapling_adaptive.db")
    return Selector(html, url=url, adaptive=True, storage_args={"storage_file": store, "url": url})


def _meta(page, names: list[str]) -> Optional[str]:
    for n in names:
        for attr in ("property", "name", "itemprop"):
            v = page.css(f'meta[{attr}="{n}"]::attr(content)').get()
            if v:
                return v.strip()
    return None


def _parse_date(s: Optional[str]) -> Optional[datetime]:
    if not s:
        return None
    try:
        d = datetime.fromisoformat(s.strip().replace("Z", "+00:00"))
        return d if d.tzinfo else d.replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def extract_article(html: str, url: str) -> dict:
    """Main text, title, publish time and language from an article page."""
    page = _selector(html, url)
    title = _meta(page, ["og:title", "twitter:title"]) or (page.css("h1::text").get() or "").strip() \
        or (page.css("title::text").get() or "").strip()
    best, best_len = "", 0
    for sel in BODY_SELECTORS:
        for el in page.css(sel)[:3]:
            paras = [clean_text(p) for p in el.css("p::text, p *::text, li::text").getall()]
            text = " ".join(p for p in paras if len(p) > 2)
            if len(text) > best_len:
                best, best_len = text, len(text)
        if best_len > 800:
            break
    if best_len < 200:  # pages without <p>: fall back to all visible text of the main block
        el = (page.css("article") or page.css("main") or page.css("body"))
        if el:
            best = clean_text(el[0].get_all_text(separator=" ", strip=True))
    published = _parse_date(_meta(page, DATE_META)) or _parse_date(page.css("time::attr(datetime)").get())
    lang = (page.css("html::attr(lang)").get() or "")[:2].lower() or None
    return {"title": clean_text(title)[:300], "text": re.sub(r"\s+", " ", best)[:MAX_TEXT].strip(),
            "published": published, "lang": guess_lang(f"{title} {best[:500]}", lang)}


def find_article_links(html: str, url: str, selector: Optional[str] = None, limit: int = 30) -> list[str]:
    """Article links on a listing page. With a selector, Scrapling saves it and re-finds it adaptively later."""
    page = _selector(html, url)
    host = urlparse(url).netloc
    hrefs: list[str] = []
    if selector:
        els = page.css(selector, identifier=f"links:{url}:{selector}", auto_save=True)
        if not els:  # layout changed: let Scrapling relocate the saved elements
            els = page.css(selector, identifier=f"links:{url}:{selector}", adaptive=True)
        for el in els:
            h = el.attrib.get("href") or (el.css("a::attr(href)").get() if el.tag != "a" else None)
            if h:
                hrefs.append(h)
    else:
        scope = page.css("main") or page.css("article") or page.css("body")
        for h in (scope[0] if scope else page).css("a::attr(href)").getall():
            hrefs.append(h)
    out = []
    for h in hrefs:
        full = page.urljoin(h.strip()).split("#")[0].rstrip("/")
        p = urlparse(full or "")
        if not full or p.netloc != host or not (selector or ARTICLE_PATH.search(p.path)):
            continue
        if full not in out and full.rstrip("/") != url.rstrip("/"):
            out.append(full)
    return out[:limit]


# ------------------------------------------------------------------ fetching
async def fetch_html(url: str) -> tuple[int, str]:
    from scrapling.fetchers import AsyncFetcher
    try:
        r = await AsyncFetcher.get(url, impersonate="chrome", stealthy_headers=True, timeout=30, retries=2,
                                   follow_redirects=True)
        status, html = r.status, r.html_content
        if status in (403, 429, 503) and STEALTH:
            raise PermissionError(status)
        return status, html
    except PermissionError:
        from scrapling.fetchers import StealthyFetcher
        r = await asyncio.to_thread(StealthyFetcher.fetch, url, headless=True, network_idle=True)
        return r.status, r.html_content


async def enrich_full_text(db, limit: int = PER_POLL) -> int:
    """Fetch full text for recent RSS articles that only have a summary."""
    rows = db.q("""SELECT i.* FROM items i JOIN sources s ON s.id=i.source
                   WHERE s.kind='rss' AND s.enabled=1 AND COALESCE(s.fulltext,1)=1 AND i.kind='article'
                   AND i.canonical_url IS NOT NULL AND i.version NOT LIKE 'full:%' AND i.deleted=0
                   ORDER BY i.published_at DESC LIMIT ?""", (limit,))
    sem = asyncio.Semaphore(CONCURRENCY)
    done = 0

    async def one(row):
        nonlocal done
        it = db._item(row)
        async with sem:
            try:
                status, html = await fetch_html(it["canonical_url"])
                if status >= 400 or not html:
                    db.x("UPDATE items SET version=? WHERE id=?", (f"full:failed:{status}", it["id"]))
                    return
                art = extract_article(html, it["canonical_url"])
                if len(art["text"]) <= len(it.get("text") or ""):
                    db.x("UPDATE items SET version=? WHERE id=?", ("full:none", it["id"]))
                    return
                rec = Record(id=it["id"], source=it["source"], external_id=it["external_id"], version="full:1",
                             operation="update", kind="article", language=art["lang"] or it["language"],
                             published_at=it["published_at"], collected_at=it["collected_at"],
                             title=it["title"] or art["title"], text=art["text"], canonical_url=it["canonical_url"],
                             linked_urls=it["linked_urls"])
                ingest(db, rec)
                done += 1
            except Exception as ex:
                log.info("full text failed %s: %s", it["canonical_url"], ex)
                db.x("UPDATE items SET version=? WHERE id=?", ("full:error", it["id"]))
            await asyncio.sleep(1)  # be polite

    await asyncio.gather(*(one(r) for r in rows))
    return done


async def poll_website(db, src: dict) -> int:
    """A website without RSS: listing page -> article links -> article pages."""
    sid = src["id"]
    now = iso(utcnow())
    db.update_source(sid, last_attempt=now, status="polling")
    try:
        status, html = await fetch_html(src["url"])
        if status >= 400:
            raise RuntimeError(f"HTTP {status}")
        links = find_article_links(html, src["url"], src.get("selector") or None)
        known = {r["external_id"] for r in db.q("SELECT external_id FROM items WHERE source=?", (sid,))}
        new_links = [u for u in links if u not in known][:PER_POLL]
        sem = asyncio.Semaphore(CONCURRENCY)
        new = 0

        async def one(u):
            nonlocal new
            async with sem:
                st, page = await fetch_html(u)
                if st >= 400 or not page:
                    return
                art = extract_article(page, u)
                if not art["title"] and not art["text"]:
                    return
                rec = Record(id=item_id(sid, u), source=sid, external_id=u, version="1", kind="article",
                             language=art["lang"] or src.get("lang") or "en",
                             published_at=art["published"] or utcnow(), collected_at=utcnow(),
                             title=art["title"], text=art["text"], canonical_url=u)
                new += ingest(db, rec)
                await asyncio.sleep(1)

        await asyncio.gather(*(one(u) for u in new_links))
        db.update_source(sid, status="ok", last_success=now, last_error=None,
                         items_count=db.one("SELECT COUNT(*) c FROM items WHERE source=?", (sid,))["c"])
        return new
    except Exception as ex:
        log.warning("website %s failed: %s", sid, ex)
        db.update_source(sid, status="error", last_error=str(ex)[:300])
        return 0


async def run_scrape_loop(db, interval: int, stop: asyncio.Event) -> None:
    if not available():
        log.warning("Scrapling not installed: full-text and website sources are off (pip install 'scrapling[fetchers]')")
        return
    while not stop.is_set():
        try:
            sites = [dict(r) for r in db.q("SELECT * FROM sources WHERE kind='web' AND enabled=1")]
            await asyncio.gather(*(poll_website(db, s) for s in sites))
            await enrich_full_text(db)
        except Exception as ex:
            log.exception("scrape loop: %s", ex)
        try:
            await asyncio.wait_for(stop.wait(), timeout=interval)
        except asyncio.TimeoutError:
            pass
