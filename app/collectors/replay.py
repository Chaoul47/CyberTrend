"""Chronological replay from JSONL with an injected clock (for tests and experiments)."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Optional

from app.collectors.base import ingest
from app.models import Record, to_utc


NAMES = {"fixture-bsky": "Demo social posts", "fixture-rss": "Demo IT notices", "fixture-vendor": "Demo vendor bulletins",
         "fixture-certfr": "Demo CERT advisories (FR)"}


def load_jsonl(path: str | Path) -> list[Record]:
    recs = []
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        if line.strip():
            recs.append(Record(**json.loads(line)))
    recs.sort(key=lambda r: (r.collected_at, r.id))
    return recs


def replay(db, path: str | Path, until: Optional[str] = None) -> int:
    """Ingest every record that arrived by `until` (simulated clock). Returns number stored."""
    stop = to_utc(until) if until else None
    for src in {r.source for r in load_jsonl(path)}:
        db.ensure_source(src, NAMES.get(src, src), "replay", str(path), "en")
    n = 0
    for r in load_jsonl(path):
        if stop and r.collected_at > stop:
            break
        n += ingest(db, r)
    for src in {r.source for r in load_jsonl(path)}:
        c = db.one("SELECT COUNT(*) c FROM items WHERE source=?", (src,))["c"]
        db.update_source(src, status="ok", items_count=c, last_success=until or "replay")
    return n
