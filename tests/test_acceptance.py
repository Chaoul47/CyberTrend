"""Acceptance tests from the ICT 337 worked example (page 10) + a few safety checks."""
import asyncio
from pathlib import Path

import pytest

from app.config import settings
from app.storage.db import DB
from app.collectors.replay import load_jsonl, replay
from app.pipeline.snapshot import build_snapshot

FIX = Path(__file__).parent / "fixtures" / "campus.jsonl"
W = ("2026-11-18T10:00:00Z", "2026-11-18T10:30:00Z")


@pytest.fixture()
def db(tmp_path, monkeypatch):
    path = tmp_path / "t.db"
    monkeypatch.setattr(settings, "db_path", path)
    monkeypatch.setattr(settings, "mcp_mode", "inproc")
    monkeypatch.setenv("CT_DB_PATH", str(path))
    import app.agents.mcp_server as ms
    monkeypatch.setattr(ms, "_db", None)
    d = DB(path)
    replay(d, FIX)
    return d


def topic_with(snap, item):
    return next(t for t in snap["topics"].values() if item in t["members"])


def test_campus_counts_and_growth(db):
    s = build_snapshot(db, *W, mode="replay", method="semantic")
    c = topic_with(s, "S01")
    assert c["raw_activity"] == 10
    assert c["distinct_activity"] == 6
    assert c["baseline_distinct"] == 2
    assert c["growth_ratio"] == 3.0
    assert set(c["origins"]) == {"N01", "N02"}


def test_redelivered_item_is_counted_once(db):
    s02 = next(r for r in load_jsonl(FIX) if r.id == "S02")
    assert db.upsert_record(s02) is False
    s = build_snapshot(db, *W, mode="replay", method="semantic", persist=False)
    assert topic_with(s, "S01")["raw_activity"] == 10


def test_boundary_and_late_arrival_excluded(db):
    s = build_snapshot(db, *W, mode="replay", method="semantic", persist=False)
    members = {m for t in s["topics"].values() for m in t["members"]}
    assert "S17" not in members  # published exactly at 10:30 -> outside [10:00, 10:30)
    assert "S18" not in members  # collected after the cutoff


def test_found_without_shared_hashtag_and_not_merged(db):
    s = build_snapshot(db, *W, mode="replay", method="semantic", persist=False)
    c = topic_with(s, "S01")
    assert {"S04", "S06", "S08", "N01", "N02"} <= set(c["members"])
    assert not {"B01", "B02", "B03"} & set(c["members"])  # #infosec browser story stays separate


def test_rankings_match_worked_example(db):
    s = build_snapshot(db, *W, mode="replay", method="semantic")
    vpn, campus = topic_with(s, "N03"), topic_with(s, "S01")
    assert s["most_discussed"][0] == vpn["topic_id"]
    assert s["fastest_rising"][0] == campus["topic_id"]
    assert vpn["distinct_activity"] == 3 and vpn["topic_id"] not in s["fastest_rising"]


def test_replay_is_reproducible(db):
    a = build_snapshot(db, *W, mode="replay", method="semantic", persist=False)
    b = build_snapshot(db, *W, mode="replay", method="semantic", persist=False)
    key = lambda s: sorted((t["raw_activity"], t["distinct_activity"], tuple(t["members"])) for t in s["topics"].values())
    assert key(a) == key(b) and a["cutoff"] == b["cutoff"]


def test_coverage_gap_excludes_history_window(db):
    db.add_gap("fixture-bsky", "2026-11-18T09:30:00Z", "2026-11-18T10:00:00Z", "test outage")
    s = build_snapshot(db, *W, mode="replay", method="semantic", persist=False)
    assert s["coverage"]["history"][0]["covered"] is False
    assert len(topic_with(s, "S01")["baseline_windows"]) == 4


def test_agent_report_cites_both_notices_and_flags_injection(db):
    from app.agents.reporter import investigate
    s = build_snapshot(db, *W, mode="replay", method="semantic")
    rep = asyncio.run(investigate(db, s, topic_with(s, "S01")["topic_id"], "fixed"))
    cited = {i for c in rep.claims for i in c.evidence_ids}
    assert {"N01", "N02"} <= cited
    assert any("campaign" in u.lower() for u in rep.unresolved)
    assert all(c.evidence_ids for c in rep.claims)
    rep2 = asyncio.run(investigate(db, s, topic_with(s, "B01")["topic_id"], "fixed"))
    assert "B03" in rep2.validation["prompt_injection_in_evidence"]
    assert all("verified" not in c.text.lower() for c in rep2.claims)


def test_mcp_tools_respect_cutoff(db):
    from app.agents.mcp_server import search_collected_sources
    ids = {i["id"] for i in search_collected_sources("fake MFA reset", limit=8, cutoff=W[1])["items"]}
    assert "S18" not in ids


def test_lexical_baseline_misses_or_merges(db):
    from app.research import rq1
    r = rq1(db, 5)["results"]
    assert r["semantic"]["recall_at_k"] >= r["lexical"]["recall_at_k"]


def test_ioc_extraction():
    from app.pipeline.enrich import extract
    e = extract("CVE-2026-1234 hit 45.83.64.1 and 10.0.0.1 from evil-update[.]xyz")
    assert e["cves"] == ["CVE-2026-1234"]
    assert e["iocs"]["ipv4"] == ["45.83.64.1"]
    assert "evil-update.xyz" in e["iocs"]["domains"]
