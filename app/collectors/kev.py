"""CISA Known Exploited Vulnerabilities feed: every entry is a CVE attackers are using right now."""
from __future__ import annotations

import asyncio
import json
import logging

import httpx

from app.collectors.base import ingest, item_id
from app.config import KEV_URL
from app.models import Record, iso, utcnow

log = logging.getLogger("collector.kev")
SID = "cisa-kev"


def load_kev_json(db, data: dict) -> int:
    new = 0
    for v in data.get("vulnerabilities", []):
        cve = v.get("cveID")
        if not cve:
            continue
        db.x("INSERT INTO kev VALUES (?,?) ON CONFLICT(cve) DO UPDATE SET data=excluded.data",
             (cve, json.dumps(v)))
        title = f"{cve}: {v.get('vendorProject','')} {v.get('product','')} — {v.get('vulnerabilityName','')}".strip()
        text = f"{v.get('shortDescription','')} Required action: {v.get('requiredAction','')} Due: {v.get('dueDate','')}"
        rec = Record(
            id=item_id(SID, cve), source=SID, external_id=cve, version=v.get("dateAdded", "1"), kind="advisory",
            published_at=f"{v.get('dateAdded', iso(utcnow())[:10])}T12:00:00Z", collected_at=utcnow(),
            title=title, text=text, canonical_url=f"https://nvd.nist.gov/vuln/detail/{cve}",
        )
        if ingest(db, rec):
            new += 1
    return new


async def run_kev_loop(db, interval: int, stop: asyncio.Event) -> None:
    db.ensure_source(SID, "CISA KEV", "kev", KEV_URL, "en")
    async with httpx.AsyncClient() as client:
        while not stop.is_set():
            db.update_source(SID, last_attempt=iso(utcnow()), status="polling")
            try:
                r = await client.get(KEV_URL, timeout=60)
                r.raise_for_status()
                new = load_kev_json(db, r.json())
                db.update_source(SID, status="ok", last_success=iso(utcnow()), last_error=None,
                                 items_count=db.one("SELECT COUNT(*) c FROM kev")["c"])
                log.info("kev: %d new", new)
            except Exception as ex:
                db.update_source(SID, status="error", last_error=str(ex)[:300])
            try:
                await asyncio.wait_for(stop.wait(), timeout=interval)
            except asyncio.TimeoutError:
                pass
