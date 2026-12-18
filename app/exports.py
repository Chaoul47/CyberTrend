"""Share a topic with other tools: MISP event (download or push) and STIX 2.1 bundle."""
from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone
from typing import Optional

import httpx

NS = uuid.UUID("6f6e3a3e-7c1f-4c8a-9e2a-1b2c3d4e5f60")  # stable ids for the same values


def _sid(kind: str, value: str) -> str:
    return f"{kind}--{uuid.uuid5(NS, kind + ':' + value)}"


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")


def _report_text(report: Optional[dict]) -> str:
    if not report:
        return ""
    lines = [report.get("summary", "")]
    for c in report.get("claims", []):
        lines.append(f"- [{c['status']}] {c['text']} (evidence: {', '.join(c['evidence_ids'])})")
    if report.get("actions"):
        lines.append("Actions: " + "; ".join(report["actions"]))
    return "\n".join(x for x in lines if x)


def misp_event(topic: dict, items: list[dict], report: Optional[dict] = None) -> dict:
    attrs = []
    for c in topic.get("cves", []):
        attrs.append({"type": "vulnerability", "category": "External analysis", "value": c, "to_ids": False})
    iocs = topic.get("iocs") or {}
    for ip in iocs.get("ipv4", []):
        attrs.append({"type": "ip-dst", "category": "Network activity", "value": ip, "to_ids": True})
    for d in iocs.get("domains", []):
        attrs.append({"type": "domain", "category": "Network activity", "value": d, "to_ids": True})
    for k in ("sha256", "sha1", "md5"):
        for h in iocs.get(k, []):
            attrs.append({"type": k, "category": "Payload delivery", "value": h, "to_ids": True})
    for it in items:
        if it.get("canonical_url") and it["kind"] in ("article", "advisory"):
            attrs.append({"type": "link", "category": "External analysis", "value": it["canonical_url"], "to_ids": False})
    text = _report_text(report)
    if text:
        attrs.append({"type": "text", "category": "Other", "value": text[:60000], "to_ids": False})
    tags = [{"name": "tlp:clear"}, {"name": "source:cybertrend"}]
    if topic.get("exploited"):
        tags.append({"name": "kev:listed"})
    if topic.get("coordinated"):
        tags.append({"name": "cybertrend:coordinated-amplification"})
    return {"Event": {
        "info": f"[CyberTrend] {topic['title'][:200]}",
        "date": (topic.get("first_seen") or _now())[:10],
        "threat_level_id": "1" if topic.get("exploited") else "2",
        "analysis": "1", "distribution": "0",
        "Tag": tags, "Attribute": attrs,
    }}


async def push_misp(url: str, key: str, event: dict, verify_tls: bool = True) -> dict:
    """POST the event to MISP (/events/add). Returns MISP's answer or an error."""
    async with httpx.AsyncClient(verify=verify_tls, timeout=30) as c:
        r = await c.post(url.rstrip("/") + "/events/add", json=event,
                         headers={"Authorization": key, "Accept": "application/json", "Content-Type": "application/json"})
        try:
            body = r.json()
        except Exception:
            body = {"text": r.text[:300]}
        return {"status": r.status_code, "ok": r.status_code < 400, "response": body}


def stix_bundle(topic: dict, items: list[dict], report: Optional[dict] = None) -> dict:
    now = _now()
    identity = {"type": "identity", "spec_version": "2.1", "id": _sid("identity", "cybertrend"),
                "created": now, "modified": now, "name": "CyberTrend", "identity_class": "system"}
    objs = [identity]
    refs = []
    for c in topic.get("cves", []):
        v = {"type": "vulnerability", "spec_version": "2.1", "id": _sid("vulnerability", c), "created": now,
             "modified": now, "name": c, "external_references": [{"source_name": "cve", "external_id": c}]}
        objs.append(v)
        refs.append(v["id"])
    iocs = topic.get("iocs") or {}
    patterns = [(f"[ipv4-addr:value = '{ip}']", ip) for ip in iocs.get("ipv4", [])]
    patterns += [(f"[domain-name:value = '{d}']", d) for d in iocs.get("domains", [])]
    for k, name in (("sha256", "SHA-256"), ("sha1", "SHA-1"), ("md5", "MD5")):
        patterns += [(f"[file:hashes.'{name}' = '{h}']", h) for h in iocs.get(k, [])]
    for pat, val in patterns:
        ind = {"type": "indicator", "spec_version": "2.1", "id": _sid("indicator", pat), "created": now,
               "modified": now, "name": val, "pattern": pat, "pattern_type": "stix", "valid_from": now,
               "created_by_ref": identity["id"], "labels": ["cybertrend"]}
        objs.append(ind)
        refs.append(ind["id"])
    rep = {"type": "report", "spec_version": "2.1", "id": _sid("report", topic["topic_id"] + topic["title"]),
           "created": now, "modified": now, "name": topic["title"][:200],
           "description": _report_text(report) or ", ".join(topic.get("keywords", [])),
           "published": now, "report_types": ["threat-report"], "created_by_ref": identity["id"],
           "object_refs": refs or [identity["id"]],
           "external_references": [{"source_name": it["source"], "url": it["canonical_url"]}
                                   for it in items if it.get("canonical_url") and it["kind"] in ("article", "advisory")][:20]}
    objs.append(rep)
    return {"type": "bundle", "id": f"bundle--{uuid.uuid4()}", "objects": objs}
