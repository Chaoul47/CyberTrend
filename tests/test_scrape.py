"""Scrapling integration: article extraction and adaptive link finding (offline HTML)."""
import pytest

from app.config import settings

ARTICLE = """<html lang="fr"><head><meta property="og:title" content="Faille critique dans une passerelle VPN">
<meta property="article:published_time" content="2026-11-17T08:30:00Z"></head><body>
<nav><a href="/">Accueil</a></nav><article><h1>Faille critique</h1>
<p>Une vulnérabilité CVE-2026-1234 permet l'exécution de code à distance sur les passerelles VPN.</p>
<p>Les attaquants exploitent la faille depuis le 15 novembre depuis l'adresse 45.83.64.1.</p>
<p>L'éditeur publie le correctif 9.4.2 et recommande de mettre à jour immédiatement.</p></article>
<footer>© site</footer></body></html>"""

LIST_V1 = """<html><body><main><ul class="news">
<li><a href="/2026/11/vpn-flaw-exploited">VPN flaw</a></li><li><a href="/2026/11/mfa-phishing-campus">MFA phishing</a></li>
</ul><a href="/about">About</a></main></body></html>"""
LIST_V2 = """<html><body><main><div class="headlines">
<li><a href="/2026/11/vpn-flaw-exploited">VPN flaw</a></li><li><a href="/2026/11/mfa-phishing-campus">MFA phishing</a></li>
<li><a href="/2026/11/new-ransomware-group">Ransomware</a></li></div><a href="/about">About</a></main></body></html>"""


@pytest.fixture(autouse=True)
def tmp_data(tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "data_dir", tmp_path)


def test_extract_article():
    from app.collectors.scrape import extract_article
    a = extract_article(ARTICLE, "https://cert.example.fr/avis/1")
    assert a["title"] == "Faille critique dans une passerelle VPN"
    assert "CVE-2026-1234" in a["text"] and "9.4.2" in a["text"]
    assert "Accueil" not in a["text"] and "©" not in a["text"]
    assert a["published"].isoformat().startswith("2026-11-17T08:30")
    assert a["lang"] == "fr"


def test_auto_links_skip_non_articles():
    from app.collectors.scrape import find_article_links
    links = find_article_links(LIST_V1, "https://news.example.com/")
    assert links == ["https://news.example.com/2026/11/vpn-flaw-exploited",
                     "https://news.example.com/2026/11/mfa-phishing-campus"]


def test_selector_survives_layout_change():
    from app.collectors.scrape import find_article_links
    url = "https://news.example.com/"
    assert len(find_article_links(LIST_V1, url, ".news a")) == 2
    # the site renamed .news -> .headlines; Scrapling relocates the saved elements
    links = find_article_links(LIST_V2, url, ".news a")
    assert "https://news.example.com/2026/11/vpn-flaw-exploited" in links
