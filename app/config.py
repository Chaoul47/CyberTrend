"""App settings. Everything can be changed with environment variables (see .env.example)."""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path


def _env(name: str, default: str) -> str:
    return os.environ.get(name, default)


@dataclass
class Settings:
    data_dir: Path = Path(_env("CT_DATA_DIR", "./data"))
    db_path: Path = field(default=None)  # set in __post_init__

    # LLM (open source, local) via Ollama
    ollama_url: str = _env("CT_OLLAMA_URL", "http://localhost:11434")
    llm_model: str = _env("CT_LLM_MODEL", "qwen3:8b")
    llm_timeout: float = float(_env("CT_LLM_TIMEOUT", "300"))
    # Qwen3 is a reasoning model: thinking off keeps JSON/tool calls fast and clean. Set CT_LLM_THINK=1 to enable.
    llm_think: bool = _env("CT_LLM_THINK", "0") == "1"
    llm_num_ctx: int = int(_env("CT_LLM_NUM_CTX", "8192"))

    # Embeddings (multilingual so EN/FR/AR posts about one story group together)
    embed_model: str = _env("CT_EMBED_MODEL", "sentence-transformers/paraphrase-multilingual-MiniLM-L12-v2")

    # MCP: "stdio" launches the tool server as a real subprocess; "inproc" runs it in the same process
    mcp_mode: str = _env("CT_MCP_MODE", "stdio")

    # Ranking defaults (from the course guide)
    window_minutes: int = int(_env("CT_WINDOW_MINUTES", "30"))
    baseline_windows: int = int(_env("CT_BASELINE_WINDOWS", "5"))
    min_distinct: int = int(_env("CT_MIN_DISTINCT", "5"))
    top_k: int = int(_env("CT_TOP_K", "5"))
    refresh_seconds: int = int(_env("CT_REFRESH_SECONDS", "120"))

    # Clustering
    dbscan_eps: float = float(_env("CT_DBSCAN_EPS", "0.55"))
    dbscan_min_samples: int = int(_env("CT_DBSCAN_MIN_SAMPLES", "2"))
    topic_match_sim: float = float(_env("CT_TOPIC_MATCH_SIM", "0.55"))

    # Research features
    use_anchors: bool = _env("CT_ANCHORS", "1") == "1"      # CVE/IOC/domain anchors for cross-lingual grouping
    defenses: bool = _env("CT_DEFENSES", "1") == "1"        # anti-poisoning defenses

    # Agent budget (course: 4 calls, 8 returned records)
    agent_max_calls: int = int(_env("CT_AGENT_MAX_CALLS", "4"))
    agent_max_records: int = int(_env("CT_AGENT_MAX_RECORDS", "8"))

    # Collectors
    live_enabled: bool = _env("CT_LIVE", "1") == "1"
    rss_poll_seconds: int = int(_env("CT_RSS_POLL_SECONDS", "300"))
    kev_poll_seconds: int = int(_env("CT_KEV_POLL_SECONDS", "3600"))
    jetstream_url: str = _env(
        "CT_JETSTREAM_URL",
        "wss://jetstream.us-east.bsky.network/xrpc/network.bsky.jetstream.subscribeEvents"
        "?collections=app.bsky.feed.post&collections=app.bsky.feed.repost&kinds=commit",
    )
    jetstream_enabled: bool = _env("CT_JETSTREAM", "1") == "1"

    # Alerts
    webhook_url: str = _env("CT_WEBHOOK_URL", "")

    host: str = _env("CT_HOST", "0.0.0.0")
    port: int = int(_env("CT_PORT", "8000"))

    def __post_init__(self):
        self.data_dir.mkdir(parents=True, exist_ok=True)
        if self.db_path is None:
            self.db_path = Path(_env("CT_DB_PATH", str(self.data_dir / "cybertrend.db")))


settings = Settings()

# Default open sources. Users can add/remove feeds in the Sources page.
DEFAULT_FEEDS = [
    {"id": "bleepingcomputer", "name": "BleepingComputer", "url": "https://www.bleepingcomputer.com/feed/", "lang": "en"},
    {"id": "thehackernews", "name": "The Hacker News", "url": "https://feeds.feedburner.com/TheHackersNews", "lang": "en"},
    {"id": "krebs", "name": "Krebs on Security", "url": "https://krebsonsecurity.com/feed/", "lang": "en"},
    {"id": "securityweek", "name": "SecurityWeek", "url": "https://www.securityweek.com/feed/", "lang": "en"},
    {"id": "therecord", "name": "The Record", "url": "https://therecord.media/feed", "lang": "en"},
    {"id": "netsec", "name": "r/netsec", "url": "https://www.reddit.com/r/netsec/.rss", "lang": "en"},
    {"id": "certfr", "name": "CERT-FR", "url": "https://www.cert.ssi.gouv.fr/feed/", "lang": "fr"},
]

# Source trust tiers. official = CERTs, CISA, vendor PSIRTs; press = security news; community = social posts.
OFFICIAL_SOURCES = {"cisa-kev", "certfr", "fixture-vendor", "fixture-certfr", "fixture-rss"}
OFFICIAL_DOMAINS = ("cisa.gov", "cert.ssi.gouv.fr", "ncsc.gov.uk", "cert.europa.eu", "msrc.microsoft.com",
                    "psirt", "security.", "/security/", "/advisories", "cert.", "nca.gov.sa", "csc.gov.ae")

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

# Scope filter for the social stream: keeps security talk only.
# This is NOT a topic watchlist: it never names a story, it only keeps the stream on-domain.
SECURITY_SCOPE_TERMS = [
    # en
    "security", "cyber", "vulnerab", "cve-", "exploit", "malware", "ransomware", "phishing", "breach",
    "hacker", "hacked", "zero-day", "0day", "infosec", "botnet", "ddos", "backdoor", "patch", "mfa",
    "credential", "spyware", "trojan", "apt", "threat actor", "data leak", "infostealer", "soc ", "siem",
    # fr
    "sécurité", "cybersécurité", "vulnérabilité", "rançongiciel", "hameçonnage", "fuite de données", "piratage",
    # ar
    "أمن", "سيبراني", "ثغرة", "اختراق", "فدية", "تصيد", "برمجيات خبيثة", "تسريب",
]
