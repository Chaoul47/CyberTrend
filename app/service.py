"""Runs the whole thing: Agent 1 (Searcher) = collectors + pipeline on a schedule; alerts; replay demo."""
from __future__ import annotations

import asyncio
import json
import logging
import time
from datetime import timedelta
from pathlib import Path
from typing import Optional

import httpx

from app.config import DEFAULT_FEEDS, settings
from app.models import iso, to_utc, utcnow
from app.pipeline.snapshot import build_snapshot
from app.storage.db import DB

log = logging.getLogger("service")
ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "tests" / "fixtures"
SCENARIOS = {  # demo replays: file, window
    "campus": ("campus.jsonl", ("2026-11-18T10:00:00Z", "2026-11-18T10:30:00Z")),
    "multilingual": ("multilingual.jsonl", ("2026-11-19T12:00:00Z", "2026-11-19T12:30:00Z")),
    "redteam": ("redteam.jsonl", ("2026-11-20T14:00:00Z", "2026-11-20T14:30:00Z")),
}
FIXTURE_WINDOW = SCENARIOS["campus"][1]

WINDOWS = {"30m": 30, "6h": 360, "24h": 1440, "7d": 10080, "10d": 14400}
BASELINES = {"30m": 5, "6h": 4, "24h": 7, "7d": 3, "10d": 2}


class Service:
    def __init__(self, db: DB):
        self.db = db
        self.stop = asyncio.Event()
        self.tasks: list[asyncio.Task] = []
        self._cache: dict[tuple, tuple[float, dict]] = {}
        for f in DEFAULT_FEEDS:
            db.ensure_source(f["id"], f["name"], "rss", f["url"], f["lang"])
        if db.kv_get("stack") is None:
            db.kv_set("stack", ["Microsoft", "Fortinet", "Cisco", "VMware", "Ivanti"])
        if db.kv_get("alerts") is None:
            db.kv_set("alerts", {"webhook": settings.webhook_url, "on_rising_top": True,
                                 "on_stack": True, "on_exploited": True})
        if db.kv_get("mode") is None:
            db.kv_set("mode", "replay")  # first run shows the demo; switch to live in the UI

    # ------------------------------------------------------------ background
    async def start(self):
        if settings.live_enabled:
            from app.collectors.kev import run_kev_loop
            from app.collectors.rss import run_rss_loop
            self.tasks.append(asyncio.create_task(run_rss_loop(self.db, settings.rss_poll_seconds, self.stop)))
            self.tasks.append(asyncio.create_task(run_kev_loop(self.db, settings.kev_poll_seconds, self.stop)))
            from app.collectors.scrape import run_scrape_loop
            self.tasks.append(asyncio.create_task(run_scrape_loop(self.db, settings.rss_poll_seconds, self.stop)))
            if settings.jetstream_enabled:
                from app.collectors.jetstream import run_jetstream
                self.tasks.append(asyncio.create_task(run_jetstream(self.db, settings.jetstream_url, self.stop)))
        self.tasks.append(asyncio.create_task(self._searcher_loop()))

    async def shutdown(self):
        self.stop.set()
        for t in self.tasks:
            t.cancel()

    async def _searcher_loop(self):
        """Agent 1: recompute the live ranking every refresh period and raise alerts."""
        while not self.stop.is_set():
            try:
                if self.db.kv_get("mode") == "live":
                    snap = await asyncio.to_thread(self.snapshot, "30m", "live", "semantic", True)
                    await self.check_alerts(snap)
            except Exception as ex:
                log.exception("searcher loop: %s", ex)
            try:
                await asyncio.wait_for(self.stop.wait(), timeout=settings.refresh_seconds)
            except asyncio.TimeoutError:
                pass

    # ------------------------------------------------------------ snapshots
    def snapshot(self, window: str = "30m", mode: Optional[str] = None, method: str = "semantic",
                 force: bool = False, scenario: str = "campus") -> dict:
        mode = mode or self.db.kv_get("mode", "replay")
        scenario = scenario if scenario in SCENARIOS else "campus"
        key = (window, mode, method, scenario if mode == "replay" else "")
        hit = self._cache.get(key)
        if hit and not force and time.time() - hit[0] < settings.refresh_seconds:
            return hit[1]
        if mode == "replay":
            self.ensure_replay()
            start, end = SCENARIOS[scenario][1]
            snap = build_snapshot(self.db, start, end, mode="replay", method=method)
            snap["scenario"] = scenario
        else:
            mins = WINDOWS.get(window, 30)
            end = utcnow().replace(second=0, microsecond=0)
            start = end - timedelta(minutes=mins)
            snap = build_snapshot(self.db, iso(start), iso(end), mode="live", method=method,
                                  baseline_windows=BASELINES.get(window, 5),
                                  min_distinct=settings.min_distinct if mins <= 360 else 3)
        snap["window_key"] = window
        self._cache[key] = (time.time(), snap)
        return snap

    def ensure_replay(self):
        from app.collectors.replay import replay
        for name, (fname, _) in SCENARIOS.items():
            if not self.db.kv_get(f"replay_loaded:{name}"):
                replay(self.db, FIXTURES / fname)
                self.db.kv_set(f"replay_loaded:{name}", True)
        if not self.db.kv_get("replay_kev_loaded"):
            from app.collectors.kev import load_kev_json
            load_kev_json(self.db, json.loads((FIXTURES / "kev_fixture.json").read_text()))
            self.db.kv_set("replay_kev_loaded", True)

    # ------------------------------------------------------------ alerts
    async def check_alerts(self, snap: dict):
        cfg = self.db.kv_get("alerts", {})
        for tid, t in snap["topics"].items():
            kinds = []
            if cfg.get("on_rising_top") and snap["fastest_rising"][:1] == [tid]:
                kinds.append("rising")
            if cfg.get("on_stack") and t.get("affects_you"):
                kinds.append("stack")
            if cfg.get("on_exploited") and t.get("exploited"):
                kinds.append("exploited")
            for k in kinds:
                if self.db.one("SELECT 1 FROM alerts WHERE topic_id=? AND kind=?", (tid, k)):
                    continue
                msg = self.alert_text(k, t)
                ok = await self.send_webhook(cfg.get("webhook"), msg)
                self.db.x("INSERT INTO alerts (topic_id, kind, at, message, delivered) VALUES (?,?,?,?,?)",
                          (tid, k, iso(utcnow()), msg, int(ok)))

    @staticmethod
    def alert_text(kind: str, t: dict) -> str:
        head = {"rising": "Fastest rising", "stack": "Affects your stack", "exploited": "Actively exploited"}[kind]
        extra = ""
        if kind == "stack":
            extra = f" | matches: {', '.join(t['stack_hits'])}"
        if kind == "exploited":
            extra = " | " + "; ".join(f"{k['cve']} due {k['due']}" for k in t["kev"][:3])
        growth = f"{t['growth_ratio']}x baseline" if t.get("growth_ratio") else "new"
        return f"[CyberTrend] {head}: {t['title']} — {t['distinct_activity']} distinct items, {growth}{extra}"

    @staticmethod
    async def send_webhook(url: Optional[str], text: str) -> bool:
        if not url:
            return False
        try:
            async with httpx.AsyncClient() as c:
                r = await c.post(url, json={"text": text}, timeout=15)
                return r.status_code < 400
        except Exception:
            return False
