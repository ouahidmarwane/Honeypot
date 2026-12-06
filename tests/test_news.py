from dashboard import news

RSS = b"""<?xml version="1.0"?><rss version="2.0"><channel><title>t</title>
<item><title>Ingram Micro hit by ransomware attack, systems offline</title>
<link>https://example.com/a</link><pubDate>Mon, 07 Jul 2025 10:00:00 +0000</pubDate>
<description>&lt;p&gt;The SafePay gang claims the attack.&lt;/p&gt;</description></item>
<item><title>Bad link</title><link>javascript:alert(1)</link></item>
</channel></rss>"""

ATOM = b"""<?xml version="1.0"?><feed xmlns="http://www.w3.org/2005/Atom">
<entry><title>Multiples vuln\xc3\xa9rabilit\xc3\xa9s dans Fortinet FortiOS</title><link href="https://example.org/b"/>
<updated>2025-07-08T09:00:00Z</updated><summary>CVE-2025-1234 exploit\xc3\xa9e activement</summary></entry></feed>"""


def test_parse_rss_strips_html_and_rejects_non_http_links():
    items = news.parse(RSS, "Test")
    assert len(items) == 1
    it = items[0]
    assert it["summary"] == "The SafePay gang claims the attack."
    assert it["ts"] == "2025-07-07T10:00:00+00:00"
    assert it["victim"] == "Ingram Micro"
    assert it["severity"] == "critical"
    assert "ransomware" in [t["k"] for t in it["types"]]


def test_parse_atom_extracts_cve_and_product():
    it = news.parse(ATOM, "CERT-FR")[0]
    assert it["link"] == "https://example.org/b"
    assert it["cves"] == ["CVE-2025-1234"]
    assert it["product"] == "Fortinet FortiOS"
    assert it["victim"] is None  # une faille n'est pas une victime
    assert it["severity"] == "critical"


def test_org_logo_domain_and_country():
    it = news.parse(RSS, "Test")[0]
    assert it["org"] == {"name": "Ingram Micro", "domain": "ingrammicro.com", "role": "Cible probable"}
    atom = news.parse(ATOM, "CERT-FR")[0]
    assert atom["org"]["domain"] == "fortinet.com" and atom["org"]["role"] == "Éditeur concerné"
    a = news.analyze("French hospital hit by LockBit ransomware attack")
    assert a["country"]["cc"] == "FR"
    assert news.analyze("Hackers target free VPN users")["org"] is None  # pas de faux positif sur « target », « free »


def test_history_is_complete_and_dated():
    from dashboard import incidents
    h = incidents.history()
    assert len(h) >= 30
    assert [i["ts"] for i in h] == sorted((i["ts"] for i in h), reverse=True)
    for i in h:
        assert i["archive"] and i["org"]["domain"] and i["details"]["impact"] and i["types"]
        assert i["link"].startswith("https://")
    assert any(i["country"] and i["country"]["cc"] == "FR" for i in h)
    assert news.HISTORY == h  # servi par /api/news après l'actualité, même sans réseau


def test_analyze_title_case_and_french():
    assert news.analyze("Ascension Confirms Data Breach Impacting 400,000 Patients")["victim"] == "Ascension"
    assert news.analyze("Cyberattaque contre la Mairie de Lyon : les services paralysés")["victim"] == "Mairie de Lyon"
    assert news.analyze("Microsoft warns of new phishing campaign")["victim"] is None
