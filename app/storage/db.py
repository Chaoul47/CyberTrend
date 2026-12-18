"""SQLite storage. One writer (a lock), WAL mode, idempotent inserts, version history for replay."""
from __future__ import annotations

import json
import sqlite3
import threading
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterable, Optional

from app.models import Record, iso, utcnow

SCHEMA = """
PRAGMA journal_mode=WAL;
PRAGMA foreign_keys=ON;

CREATE TABLE IF NOT EXISTS items (
  id TEXT PRIMARY KEY,
  source TEXT NOT NULL,
  external_id TEXT NOT NULL,
  version TEXT NOT NULL,
  operation TEXT NOT NULL,
  kind TEXT NOT NULL,
  language TEXT,
  published_at TEXT NOT NULL,
  collected_at TEXT NOT NULL,
  title TEXT,
  text TEXT,
  canonical_url TEXT,
  linked_urls TEXT,
  parent_id TEXT,
  author TEXT,
  content_group TEXT,
  deleted INTEGER DEFAULT 0,
  UNIQUE(source, external_id)
);
CREATE INDEX IF NOT EXISTS ix_items_pub ON items(published_at);
CREATE INDEX IF NOT EXISTS ix_items_parent ON items(parent_id);
CREATE INDEX IF NOT EXISTS ix_items_url ON items(canonical_url);

CREATE TABLE IF NOT EXISTS item_versions (
  source TEXT, external_id TEXT, version TEXT, operation TEXT,
  collected_at TEXT, payload TEXT,
  PRIMARY KEY (source, external_id, version, operation)
);

CREATE TABLE IF NOT EXISTS enrich (
  item_id TEXT PRIMARY KEY, cves TEXT, iocs TEXT
);

CREATE TABLE IF NOT EXISTS sources (
  id TEXT PRIMARY KEY, name TEXT, kind TEXT, url TEXT, lang TEXT,
  enabled INTEGER DEFAULT 1, status TEXT DEFAULT 'idle',
  last_attempt TEXT, last_success TEXT, last_error TEXT,
  items_count INTEGER DEFAULT 0, lag_seconds REAL,
  etag TEXT, last_modified TEXT, cursor TEXT
);

CREATE TABLE IF NOT EXISTS gaps (
  id INTEGER PRIMARY KEY AUTOINCREMENT, source TEXT, start TEXT, end TEXT, reason TEXT
);

CREATE TABLE IF NOT EXISTS topics (
  id TEXT PRIMARY KEY, label TEXT, keywords TEXT, centroid TEXT,
  first_seen TEXT, last_seen TEXT, method TEXT
);

CREATE TABLE IF NOT EXISTS snapshots (
  id TEXT PRIMARY KEY, created_at TEXT, mode TEXT, method TEXT,
  window_start TEXT, window_end TEXT, data TEXT
);

CREATE TABLE IF NOT EXISTS topic_items (
  snapshot_id TEXT, topic_id TEXT, item_id TEXT,
  PRIMARY KEY (snapshot_id, topic_id, item_id)
);

CREATE TABLE IF NOT EXISTS reports (
  id INTEGER PRIMARY KEY AUTOINCREMENT, topic_id TEXT, snapshot_id TEXT,
  condition TEXT, created_at TEXT, data TEXT
);

CREATE TABLE IF NOT EXISTS traces (
  id INTEGER PRIMARY KEY AUTOINCREMENT, trace_id TEXT, at TEXT, data TEXT
);
CREATE INDEX IF NOT EXISTS ix_traces ON traces(trace_id);

CREATE TABLE IF NOT EXISTS translations (
  key TEXT PRIMARY KEY, lang TEXT, text TEXT, provider TEXT
);

CREATE TABLE IF NOT EXISTS kv (
  key TEXT PRIMARY KEY, value TEXT
);

CREATE TABLE IF NOT EXISTS kev (
  cve TEXT PRIMARY KEY, data TEXT
);

CREATE TABLE IF NOT EXISTS alerts (
  id INTEGER PRIMARY KEY AUTOINCREMENT, topic_id TEXT, kind TEXT, at TEXT, message TEXT, delivered INTEGER
);
"""


class DB:
    def __init__(self, path: Path | str):
        self.path = str(path)
        self._lock = threading.RLock()
        self.conn = sqlite3.connect(self.path, check_same_thread=False, isolation_level=None)
        self.conn.row_factory = sqlite3.Row
        self.conn.executescript(SCHEMA)
        cols = {r["name"] for r in self.conn.execute("PRAGMA table_info(sources)")}
        for col, ddl in (("fulltext", "INTEGER DEFAULT 1"), ("selector", "TEXT")):
            if col not in cols:
                self.conn.execute(f"ALTER TABLE sources ADD COLUMN {col} {ddl}")

    # ---------- low level ----------
    @contextmanager
    def tx(self):
        with self._lock:
            self.conn.execute("BEGIN IMMEDIATE")
            try:
                yield self.conn
                self.conn.execute("COMMIT")
            except Exception:
                self.conn.execute("ROLLBACK")
                raise

    def q(self, sql: str, args: Iterable[Any] = ()) -> list[sqlite3.Row]:
        with self._lock:
            return self.conn.execute(sql, tuple(args)).fetchall()

    def one(self, sql: str, args: Iterable[Any] = ()) -> Optional[sqlite3.Row]:
        rows = self.q(sql, args)
        return rows[0] if rows else None

    def x(self, sql: str, args: Iterable[Any] = ()) -> None:
        with self._lock:
            self.conn.execute(sql, tuple(args))

    # ---------- items ----------
    def upsert_record(self, r: Record) -> bool:
        """Store a record. Returns True if it changed anything (redelivery of the same version is a no-op)."""
        payload = r.model_dump_json()
        with self.tx() as c:
            cur = c.execute(
                "INSERT OR IGNORE INTO item_versions VALUES (?,?,?,?,?,?)",
                (r.source, r.external_id, r.version, r.operation, iso(r.collected_at), payload),
            )
            if cur.rowcount == 0:
                return False  # exact redelivery -> idempotent
            existing = c.execute(
                "SELECT id FROM items WHERE source=? AND external_id=?", (r.source, r.external_id)
            ).fetchone()
            if r.operation == "delete":
                if existing:
                    c.execute("UPDATE items SET deleted=1, version=? WHERE id=?", (r.version, existing["id"]))
                return True
            row = (
                r.source, r.external_id, r.version, r.operation, r.kind, r.language,
                iso(r.published_at), iso(r.collected_at), r.title, r.text, r.canonical_url,
                json.dumps(r.linked_urls), r.parent_id, r.author,
            )
            if existing:
                c.execute(
                    """UPDATE items SET source=?, external_id=?, version=?, operation=?, kind=?, language=?,
                       published_at=?, collected_at=?, title=?, text=?, canonical_url=?, linked_urls=?,
                       parent_id=?, author=?, deleted=0 WHERE id=?""",
                    row + (existing["id"],),
                )
            else:
                c.execute(
                    """INSERT INTO items (source, external_id, version, operation, kind, language, published_at,
                       collected_at, title, text, canonical_url, linked_urls, parent_id, author, id)
                       VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                    row + (r.id,),
                )
            return True

    def items_between(self, start: str, end: str, cutoff: Optional[str] = None) -> list[dict]:
        """Active items published in [start, end) and collected by the cutoff (no future leakage)."""
        sql = "SELECT * FROM items WHERE deleted=0 AND published_at>=? AND published_at<?"
        args: list[Any] = [start, end]
        if cutoff:
            sql += " AND collected_at<=?"
            args.append(cutoff)
        sql += " ORDER BY published_at"
        return [self._item(r) for r in self.q(sql, args)]

    def item(self, item_id: str) -> Optional[dict]:
        r = self.one("SELECT * FROM items WHERE id=?", (item_id,))
        return self._item(r) if r else None

    def items_by_ids(self, ids: list[str]) -> list[dict]:
        if not ids:
            return []
        marks = ",".join("?" * len(ids))
        return [self._item(r) for r in self.q(f"SELECT * FROM items WHERE id IN ({marks})", ids)]

    @staticmethod
    def _item(r: sqlite3.Row) -> dict:
        d = dict(r)
        d["linked_urls"] = json.loads(d.get("linked_urls") or "[]")
        return d

    def set_content_groups(self, mapping: dict[str, str]) -> None:
        with self.tx() as c:
            c.executemany("UPDATE items SET content_group=? WHERE id=?", [(g, i) for i, g in mapping.items()])

    # ---------- key/value ----------
    def kv_get(self, key: str, default=None):
        r = self.one("SELECT value FROM kv WHERE key=?", (key,))
        return json.loads(r["value"]) if r else default

    def kv_set(self, key: str, value) -> None:
        self.x("INSERT INTO kv VALUES (?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
               (key, json.dumps(value)))

    # ---------- sources ----------
    def ensure_source(self, sid: str, name: str, kind: str, url: str = "", lang: str = "en",
                      selector: str | None = None) -> None:
        self.x("INSERT OR IGNORE INTO sources (id, name, kind, url, lang, selector) VALUES (?,?,?,?,?,?)",
               (sid, name, kind, url, lang, selector))

    def source(self, sid: str) -> Optional[dict]:
        r = self.one("SELECT * FROM sources WHERE id=?", (sid,))
        return dict(r) if r else None

    def update_source(self, sid: str, **fields) -> None:
        if not fields:
            return
        cols = ", ".join(f"{k}=?" for k in fields)
        self.x(f"UPDATE sources SET {cols} WHERE id=?", list(fields.values()) + [sid])

    def add_gap(self, source: str, start: str, end: str, reason: str) -> None:
        self.x("INSERT INTO gaps (source, start, end, reason) VALUES (?,?,?,?)", (source, start, end, reason))

    # ---------- traces ----------
    def trace(self, trace_id: str, data: dict) -> None:
        self.x("INSERT INTO traces (trace_id, at, data) VALUES (?,?,?)",
               (trace_id, iso(utcnow()), json.dumps(data, ensure_ascii=False)))

    def get_trace(self, trace_id: str) -> list[dict]:
        return [json.loads(r["data"]) | {"at": r["at"]}
                for r in self.q("SELECT * FROM traces WHERE trace_id=? ORDER BY id", (trace_id,))]
