"""Typed records shared across the app (validated with Pydantic)."""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Literal, Optional

from pydantic import BaseModel, Field, field_validator


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def to_utc(v) -> datetime:
    if isinstance(v, str):
        v = datetime.fromisoformat(v.replace("Z", "+00:00"))
    if v.tzinfo is None:
        v = v.replace(tzinfo=timezone.utc)
    return v.astimezone(timezone.utc)


def iso(dt: datetime) -> str:
    return to_utc(dt).strftime("%Y-%m-%dT%H:%M:%SZ")


class Record(BaseModel):
    """One normalized item from any source (post, repost, article, advisory)."""

    id: str                                   # internal id, e.g. S01 / N01 / bsky:... / rss:...
    source: str                               # source id (bluesky, bleepingcomputer, kev, fixture...)
    external_id: str                          # identity inside the source (AT-URI, GUID, URL, CVE)
    version: str = "1"                        # cursor / edit version
    operation: Literal["create", "update", "delete"] = "create"
    kind: Literal["post", "repost", "article", "advisory"] = "post"
    language: str = "en"
    published_at: datetime
    collected_at: datetime = Field(default_factory=utcnow)
    title: str = ""
    text: str = ""
    canonical_url: Optional[str] = None
    linked_urls: list[str] = []
    parent_id: Optional[str] = None           # repost -> original external_id
    author: Optional[str] = None

    @field_validator("published_at", "collected_at", mode="before")
    @classmethod
    def _utc(cls, v):
        return to_utc(v)

    @property
    def full_text(self) -> str:
        if self.title and self.title not in self.text:
            return f"{self.title}. {self.text}".strip()
        return self.text or self.title


class Claim(BaseModel):
    text: str
    evidence_ids: list[str]
    status: Literal["confirmed", "single_source", "discussed", "unresolved"] = "single_source"


class TopicReport(BaseModel):
    topic_id: str
    mode: str
    condition: Literal["adaptive", "fixed", "extractive"] = "adaptive"
    window_start: str
    window_end: str
    title: str
    summary: str = ""
    raw_activity: int
    distinct_activity: int
    baseline_distinct: Optional[float] = None
    growth_ratio: Optional[float] = None
    claims: list[Claim] = []
    unresolved: list[str] = []
    actions: list[str] = []
    coverage: dict = {}
    model: str = ""
    generated_at: str
    trace_id: str
    validation: dict = {}
