"""Pull CVEs and IOCs out of text, and match topics to KEV + the customer's tech stack."""
from __future__ import annotations

import ipaddress
import json
import re

CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.I)
IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
SHA256_RE = re.compile(r"\b[a-fA-F0-9]{64}\b")
SHA1_RE = re.compile(r"\b[a-fA-F0-9]{40}\b")
MD5_RE = re.compile(r"\b[a-fA-F0-9]{32}\b")
DOMAIN_RE = re.compile(r"\b(?:[a-z0-9-]+\[?\.\]?)+(?:com|net|org|io|ru|cn|xyz|top|info|biz|online|site|club|co|me|app|dev)\b", re.I)
COMMON_DOMAINS = {
    "github.com", "twitter.com", "x.com", "bsky.app", "google.com", "microsoft.com", "youtube.com", "reddit.com",
    "bleepingcomputer.com", "thehackernews.com", "nvd.nist.gov", "cisa.gov", "linkedin.com", "facebook.com",
}


def extract(text: str) -> dict:
    text = text or ""
    cves = sorted({c.upper() for c in CVE_RE.findall(text)})
    ips = []
    for ip in IPV4_RE.findall(text):
        try:
            a = ipaddress.ip_address(ip)
            if not (a.is_private or a.is_loopback or a.is_unspecified):
                ips.append(ip)
        except ValueError:
            pass
    sha256 = SHA256_RE.findall(text)
    no256 = SHA256_RE.sub(" ", text)
    sha1 = SHA1_RE.findall(no256)
    md5 = MD5_RE.findall(SHA1_RE.sub(" ", no256))
    domains = []
    for d in DOMAIN_RE.findall(text.lower()):
        d = d.replace("[.]", ".").replace("[", "").replace("]", "")
        if d not in COMMON_DOMAINS and not d.endswith(".example.com"):
            domains.append(d)
    return {
        "cves": cves,
        "iocs": {"ipv4": sorted(set(ips)), "domains": sorted(set(domains))[:20],
                 "sha256": sorted(set(sha256)), "sha1": sorted(set(sha1)), "md5": sorted(set(md5))},
    }


def enrich_item(db, item_id: str) -> None:
    it = db.item(item_id)
    if not it:
        return
    e = extract(f"{it.get('title') or ''} {it.get('text') or ''}")
    db.x("INSERT INTO enrich VALUES (?,?,?) ON CONFLICT(item_id) DO UPDATE SET cves=excluded.cves, iocs=excluded.iocs",
         (item_id, json.dumps(e["cves"]), json.dumps(e["iocs"])))


def topic_enrichment(db, item_ids: list[str], texts: list[str], cutoff: str | None = None) -> dict:
    """CVEs/IOCs across a topic, KEV status for each CVE, and tech-stack hits."""
    cves: set[str] = set()
    iocs: dict[str, set] = {"ipv4": set(), "domains": set(), "sha256": set(), "sha1": set(), "md5": set()}
    if item_ids:
        marks = ",".join("?" * len(item_ids))
        for r in db.q(f"SELECT cves, iocs FROM enrich WHERE item_id IN ({marks})", item_ids):
            cves.update(json.loads(r["cves"] or "[]"))
            for k, v in json.loads(r["iocs"] or "{}").items():
                iocs.setdefault(k, set()).update(v)
    kev = []
    for c in sorted(cves):
        row = db.one("SELECT data FROM kev WHERE cve=?", (c,))
        if row:
            d = json.loads(row["data"])
            if cutoff and (d.get("dateAdded") or "9999") > cutoff[:10]:
                continue  # not yet on the KEV list at that time (no look-ahead)
            kev.append({"cve": c, "vendor": d.get("vendorProject"), "product": d.get("product"),
                        "action": d.get("requiredAction"), "due": d.get("dueDate"),
                        "ransomware": d.get("knownRansomwareCampaignUse")})
    stack = db.kv_get("stack", [])
    blob = " ".join(texts).lower()
    hits = [s for s in stack if s and re.search(r"\b" + re.escape(s.lower()) + r"\b", blob)]
    for k in kev:  # KEV vendor/product match counts too
        for s in stack:
            if s and s.lower() in f"{k['vendor']} {k['product']}".lower() and s not in hits:
                hits.append(s)
    return {"cves": sorted(cves), "kev": kev, "stack_hits": hits,
            "iocs": {k: sorted(v) for k, v in iocs.items() if v}}
