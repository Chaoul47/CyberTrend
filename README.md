# CyberTrend

Live discovery of emerging cybersecurity topics with two agents, built for the ICT 337 capstone and ready to grow into a product.

- **Agent 1, the Searcher** collects from open sources, removes duplicates, groups posts by meaning (no topic watchlist), tracks topics over time and ranks them.
- **Agent 2, the Reporter** (the course's Topic Investigator) picks its own **MCP tools** to gather evidence, then writes a report where every claim cites a source. Code then checks it.
- English, Arabic and French interface, with right-to-left layout for Arabic. Content is translated by a local model.
- Everything is open source and runs in Docker.

![Overview](docs/overview.png)

## What makes it different (research contributions)

| # | Gap in existing work | What CyberTrend adds | Result on the labeled demo data |
|---|---|---|---|
| RQ4 | Few systems test what happens when attackers plant posts to fool a threat-intel agent | Defenses: coordinated-push detection, removing hidden instructions from evidence, source trust levels, and a check that attribution claims have an official source | Fake items counted as distinct: 9 → 1. Fake story in top lists: yes → no. Genuine topic contamination: 55% → 0%. Hidden instruction reached the writer: yes → no |
| RQ5 | Early-warning studies compare social media with NVD, not a live ranking system with CISA KEV | Lead-time tracker: when a CVE was first ranked vs the day CISA listed it as exploited. KEV lookups never use future data | 2 of 2 KEV CVEs ranked early, median lead 23.5 h. The fake CVE never counted |
| RQ6 | Arabic security work is mostly classification; nobody detects rising cyber topics across Arabic, French and English | Language-free anchors (CVE, IP, domain, hash) combined with multilingual embeddings | Cross-lingual completeness: 40% → 100%. The VPN story is grouped 6/6 across EN/AR/FR |
| Bench | Most benchmarks are fixed sets of documents | A time-cutoff benchmark (3 replays + labels + rules) others can reuse | Download it from the Research page |

These demo numbers use the backup grouping method (TF-IDF). Rerun them with the multilingual model and the LLM switched on, and on real labeled data, before putting them in the paper.

Also: MISP push and export, STIX 2.1 export, print-to-PDF reports, and Arabic/French/English demo scenarios.

## Run it with Docker

```bash
cp .env.example .env
docker compose up -d --build
# first run only: wait for the model to download
docker compose logs -f model-pull
```

Open http://localhost:8000. The app starts on **Demo data** (the worked example from the course). Click **Live** in the top bar to switch to real sources.

The first build downloads CPU PyTorch, the multilingual embedding model and the Argos translation packages. For a small image without them, use `ML=0 docker compose up --build`. The app still works, but grouping uses TF-IDF and translation needs Ollama.

## Run it without Docker

```bash
pip install -r requirements.txt            # add requirements-ml.txt for embeddings + offline translation
ollama pull qwen2.5:7b-instruct            # optional: the agent and translation use it
uvicorn app.main:app --port 8000
pytest -q                                  # 21 tests: worked example, Scrapling, RQ4-RQ6, exports
```

## How the agent picks a tool (MCP)

1. `app/agents/mcp_server.py` is an MCP server with 6 read-only tools: `get_timeline`, `representative_items`, `trace_origins`, `search_collected_sources`, `read_full_article` and `lookup_cve`.
2. The Reporter connects (as a real subprocess over stdio by default), calls `list_tools()`, and passes each tool's name, description and schema to the LLM.
3. The LLM chooses the next tool from the evidence so far. The app runs it with `call_tool()` and returns the result.
4. The app always injects the time cutoff and snapshot ID, so the agent can't see future data or reach the internet. The budget is 4 calls and 8 records.
5. **Fixed retrieval** uses the same model and budget but follows a set rule (RQ3 baseline). With no LLM running, the app writes a safe report from source titles only.

You can plug the same server into any MCP client: `python -m app.agents.mcp_server`.

## Sources (all free)

BleepingComputer, The Hacker News, Krebs on Security, SecurityWeek, The Record, r/netsec, CERT-FR (French), CISA KEV, and Bluesky Jetstream. You can add any RSS feed, including Arabic ones, on the Sources page. The social stream keeps only security talk using a scope filter in EN/FR/AR. This filter never names a story, so it is not a topic watchlist.

## Scrapling (full text + websites without RSS)

The app uses [Scrapling](https://github.com/D4Vinci/Scrapling) in two ways:

1. **Full article text.** RSS only gives a short summary. After each poll, the Searcher fetches the article page with Scrapling's browser-impersonating client and keeps the main text. This gives grouping, CVE and IOC extraction and the agent the whole story. You can turn it on or off per feed on the Sources page.
2. **Websites without RSS.** Add a news page as "Website without RSS". Give a CSS selector for the article links, or leave it empty to find them automatically. Scrapling saves the selector, so it can find the links again if the site changes its layout.

The agent never browses the web. It gets one more MCP tool, `read_full_article`, which reads text the collector already fetched, inside the time cutoff. For sites behind anti-bot pages, build with `STEALTH=1` and set `CT_SCRAPE_STEALTH=1`. Respect each site's terms and robots rules.

## What the course documents asked for, and where it is

| Requirement | Where |
|---|---|
| Pydantic records, SQLite, one writer, version history, idempotent redelivery | `app/models.py`, `app/storage/db.py` |
| Jetstream WebSocket with cursor, backoff and coverage gaps; RSS with ETag | `app/collectors/` |
| JSONL replay with simulated clock | `app/collectors/replay.py`, `tests/fixtures/` |
| Two-level dedupe (redelivery, then reposts and copies) | `app/pipeline/dedupe.py` |
| Lexical vs semantic discovery (Sentence Transformers + DBSCAN, cosine) | `app/pipeline/snapshot.py`, `embed.py` |
| Topic tracking, raw / distinct counts, median baseline, growth, eligibility, Newly observed | `app/pipeline/snapshot.py` |
| Topic Investigator, fixed vs adaptive retrieval, claim validation, prompt injection treated as data | `app/agents/reporter.py` |
| Dashboard, topic detail, source health, JSON report, CSV ranking, JSONL tool traces | `app/main.py`, `app/web/` |
| RQ1 / RQ2 experiments | Research page, `app/research.py` |
| Acceptance tests (10 raw, 6 distinct, baseline 2, 3.0x; VPN leads raw; campus leads rising) | `tests/test_acceptance.py` |

## Product features beyond the course

- **Your stack:** list your vendors, and topics that mention them get flagged.
- **Actively exploited:** CVEs are matched to the CISA KEV list, including the required action and due date.
- **Indicators:** CVEs, IPs, domains and hashes are extracted, with CSV export for blocklists.
- **Alerts:** Slack, Teams or any webhook, sent when a topic hits #1, touches your stack, or is exploited.
- **Ask the agent:** questions answered from collected sources, with citations.
- **Languages:** EN / AR / FR interface, right-to-left for Arabic, and translation cached in the database.

## Folder layout

```
app/collectors/   jetstream, rss, kev, scrape (Scrapling), replay
app/storage/      SQLite schema and access
app/pipeline/     dedupe, embeddings, discovery + ranking, enrichment
app/agents/       MCP server, LLM client, Reporter agent
app/web/          the interface (no build step)
tests/fixtures/   synthetic replay + expected results
```
