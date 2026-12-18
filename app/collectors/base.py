"""Shared helpers for collectors."""
from __future__ import annotations

import hashlib
import html
import re

from app.models import Record

_TAG = re.compile(r"<[^>]+>")
_WS = re.compile(r"\s+")
_URL = re.compile(r"https?://[^\s<>\"')\]]+")
_AR = re.compile(r"[؀-ۿ]")
_FR_WORDS = {"le", "la", "les", "des", "une", "est", "pour", "dans", "sur", "avec", "vulnérabilité", "sécurité", "et"}


def item_id(source: str, external_id: str) -> str:
    return f"{source}:{hashlib.sha1(external_id.encode()).hexdigest()[:12]}"


def clean_text(s: str) -> str:
    s = html.unescape(_TAG.sub(" ", s or ""))
    return _WS.sub(" ", s).strip()


def find_urls(s: str) -> list[str]:
    return list(dict.fromkeys(u.rstrip(".,;") for u in _URL.findall(s or "")))


def normalize_url(u: str | None) -> str | None:
    if not u:
        return u
    u = u.strip()
    u = re.sub(r"[?&](utm_[^=&]+|fbclid|gclid)=[^&]*", "", u)
    return u.rstrip("/").replace("http://", "https://")


def guess_lang(text: str, hint: str | None = None) -> str:
    if _AR.search(text or ""):
        return "ar"
    words = set(re.findall(r"[a-zàâçéèêëîïôûùüÿœ]+", (text or "").lower()))
    if len(words & _FR_WORDS) >= 2:
        return "fr"
    return hint or "en"


def in_scope(text: str, terms: list[str]) -> bool:
    t = (text or "").lower()
    return any(term in t for term in terms)


def ingest(db, rec: Record) -> bool:
    """Validate + store one record. Returns True if new/changed."""
    from app.pipeline.enrich import enrich_item  # local import avoids cycles

    changed = db.upsert_record(rec)
    if changed and rec.operation != "delete":
        row = db.one("SELECT id FROM items WHERE source=? AND external_id=?", (rec.source, rec.external_id))
        enrich_item(db, row["id"])
    return changed
