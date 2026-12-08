"""Veille cyber en direct : actualité des attaques publiée par la presse spécialisée et le CERT-FR.

Les flux RSS / Atom publics sont récupérés en arrière-plan (toutes les HP_NEWS_REFRESH secondes) par le
serveur du dashboard ; rien n'est envoyé aux sites, à part la requête HTTP elle-même. Chaque article est
ensuite analysé par des règles simples (FR + EN) :
  - nature de l'attaque (rançongiciel, fuite de données, faille exploitée, DDoS, phishing, espionnage…)
  - CVE citées, cible probable (entreprise / organisation nommée dans le titre), produit vulnérable
  - gravité (critique : rançongiciel, zero-day, exploitation active, alerte CERT-FR)
Ces déductions sont des heuristiques sur le titre et le résumé : elles sont présentées comme « probables ».

Désactivable avec HP_NEWS_ENABLED=false (dashboard sans aucun accès sortant).
"""
import hashlib
import html
import os
import re
import threading
import time
import urllib.request
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime

from . import incidents

ENABLED = os.getenv("HP_NEWS_ENABLED", "true").lower() not in ("0", "false", "no")
REFRESH = int(os.getenv("HP_NEWS_REFRESH", "600"))
MAX_BYTES = 3_000_000
DEFAULT_FEEDS = [
    ("CERT-FR", "https://www.cert.ssi.gouv.fr/alerte/feed/"),
    ("CERT-FR", "https://www.cert.ssi.gouv.fr/actualite/feed/"),
    ("BleepingComputer", "https://www.bleepingcomputer.com/feed/"),
    ("The Hacker News", "https://feeds.feedburner.com/TheHackersNews"),
    ("The Record", "https://therecord.media/feed"),
    ("SecurityWeek", "https://www.securityweek.com/feed/"),
    ("Zataz", "https://www.zataz.com/feed/"),
]


def feeds():
    """HP_NEWS_FEEDS="Nom=https://…/feed,Autre=https://…" remplace la liste par défaut."""
    env = os.getenv("HP_NEWS_FEEDS")
    if not env:
        return DEFAULT_FEEDS
    out = []
    for part in env.split(","):
        if "=" in part:
            name, url = part.split("=", 1)
            if url.strip().startswith(("https://", "http://")):
                out.append((name.strip(), url.strip()))
    return out


# --------------------------------------------------------------- analyse
TYPES = [  # (clé, libellé, motif) : un article peut avoir plusieurs natures
    ("attack", "Cyberattaque", r"cyber-?attaque|cyber-?attack|\bhacked\b|piratage|pirat[ée]e?s?\b|intrusion|compromised|compromis(e|sion)\b|security incident|incident de s[ée]curit[ée]"),
    ("ransomware", "Rançongiciel", r"ransomware|ran[cç]ongiciel|lockbit|blackcat|alphv|akira|cl0p|\bclop\b|black ?basta|ransomhub|qilin|medusa ransomware|play ransomware|rhysida|8base"),
    ("leak", "Fuite de données", r"data breach|breach|leak(ed|s)?\b|exposed (data|records|database)|stolen data|fuite de donn[ée]es|donn[ée]es (vol[ée]es|d[ée]rob[ée]es|expos[ée]es)|exfiltr"),
    ("vuln", "Faille", r"\bcve-\d{4}-\d+|zero-day|0-day|vulnerabilit|vuln[ée]rabilit|\bflaws?\b|failles?\b|\bexploit(ed|ation|s)?\b|patch(es|ed)?\b|correctif"),
    ("ddos", "DDoS", r"\bddos\b|d[ée]ni de service"),
    ("phishing", "Phishing", r"phishing|hame[cç]onnage|smishing|vishing|credential harvest"),
    ("malware", "Malware", r"malware|trojan|botnet|backdoor|infostealer|stealer|logiciel malveillant|\brat\b|loader|wiper|cheval de troie"),
    ("apt", "Espionnage / APT", r"\bapt ?\d*\b|state-sponsored|nation-state|espionage|espionnage|lazarus|volt typhoon|salt typhoon|fancy bear|sandworm|kimsuky|turla|charming kitten"),
    ("supply", "Chaîne d'approvisionnement", r"supply[- ]chain|cha[iî]ne d'approvisionnement|malicious (npm|pypi)|\bnpm\b|\bpypi\b"),
    ("justice", "Arrestation / justice", r"arrest(ed)?|sentenced|indicted|charged|extradit|seized|takedown|d[ée]mantel|interpell|condamn"),
]
_TYPES = [(k, label, re.compile(rx, re.I)) for k, label, rx in TYPES]
CRITICAL = re.compile(r"zero-day|0-day|actively exploited|exploit[ée]e? activement|under active exploitation|emergency patch|ransomware|ran[cç]ongiciel", re.I)
CVE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.I)

_NAME = r"[A-ZÀ-Ý0-9][\w&.'’\-]*(?: (?:[A-ZÀ-Ý0-9&][\w&.'’\-]*|of|de|du|des|and|et))*"
VICTIM = [re.compile(p) for p in (
    # (?i:…) : les verbes sont reconnus même dans les titres en Title Case (« Ascension Says Data Breach… »)
    rf"^(?P<v>{_NAME}) (?i:confirms|discloses|notifies|suffers|investigat\w*|hit by|struck by|targeted by|recovering from|restores|shuts down|takes systems offline)\b",
    rf"(?i:attack|breach|ransomware attack|cyberattack|hack|incident|outage) (?i:on|at|against|hits?|impacting) (?P<v>{_NAME})",
    rf"(?i:cyberattaque|attaque|piratage|fuite de donn[ée]es|ran[cç]ongiciel|incident) (?i:contre|chez|visant|touchant|frappant|de|du) (?:l[ae] |les |l'|l’)?(?P<v>{_NAME})",
    rf"^(?P<v>{_NAME}) (?i:victime|touch[ée]e?s?|frapp[ée]e?s?|cibl[ée]e?s?|pirat[ée]e?s?|paralys[ée]e?s?)\b",
)]
NOT_VICTIM = re.compile(r"^(french|american|british|german|russian|chinese|european|us|uk|eu|major|global|several|multiple|many|"
                        r"the|a|an|new|hackers?|researchers?|experts?|cisa|fbi|europol|police|microsoft patch|google patch|attackers?|threat actors?|cybercriminals?|les?|la|un|une|des|nouvel(le)?|pirates?|chercheurs?|alerte|vuln[ée]rabilit[ée]s?)\b", re.I)
PRODUCT = re.compile(rf"(?i:vuln[ée]rabilit[ée]s? dans|vulnerabilit(?:y|ies) in|flaws? in|zero-day in|faille dans|bug in) (?:les? |la |l'|l’)?(?P<p>{_NAME})")


def _clean_name(v: str) -> str | None:
    v = re.sub(r"[\s,:;.'’\-]+$", "", v).strip()
    v = re.sub(r"\s+(says|confirms|after|amid|over|in|with|to|for|pour|apr[eè]s|dans|avec)$", "", v, flags=re.I)
    if len(v) < 2 or len(v) > 45 or NOT_VICTIM.match(v):
        return None
    return v


def analyze(title: str, summary: str = "", source: str = "") -> dict:
    text = f"{title}\n{summary}"
    types = [{"k": k, "label": label} for k, label, rx in _TYPES if rx.search(text)]
    victim = None
    # une cible n'a de sens que pour une attaque subie, pas pour une simple faille (« Microsoft confirme une faille »)
    attacked = any(t["k"] in ("attack", "ransomware", "leak", "ddos", "phishing", "malware", "apt", "supply") for t in types)
    for rx in VICTIM if attacked else ():
        m = rx.search(title)
        if m and (victim := _clean_name(m.group("v"))):
            break
    product = None
    m = PRODUCT.search(title) or PRODUCT.search(summary[:300])
    if m:
        product = _clean_name(m.group("p"))
    cves = sorted({c.upper() for c in CVE.findall(text)})[:6]
    critical = bool(CRITICAL.search(text)) or (source == "CERT-FR" and "alerte" in text.lower())
    return {"types": types or [{"k": "other", "label": "Actualité"}], "victim": victim, "product": product,
            "cves": cves, "severity": "critical" if critical else "high" if types else "info",
            "org": incidents.find_org(victim, product, title),
            "country": incidents.detect_country(title, summary), "archive": False, "details": None}


# --------------------------------------------------------------- RSS / Atom
TAG = re.compile(r"<[^>]+>")


def _text(s: str | None, limit: int) -> str:
    s = html.unescape(TAG.sub(" ", s or ""))
    s = re.sub(r"\s+", " ", s).strip()
    return s if len(s) <= limit else s[: limit - 1].rsplit(" ", 1)[0] + "…"


def _date(s: str | None) -> str:
    if s:
        for parse in (parsedate_to_datetime, lambda x: datetime.fromisoformat(x.replace("Z", "+00:00"))):
            try:
                d = parse(s.strip())
                d = d if d.tzinfo else d.replace(tzinfo=timezone.utc)
                return d.astimezone(timezone.utc).isoformat(timespec="seconds")
            except (TypeError, ValueError, IndexError):
                continue
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def parse(xml: bytes, source: str) -> list[dict]:
    """RSS 2.0 et Atom. Le contenu est non fiable : seul du texte brut et des liens http(s) sont conservés."""
    root = ET.fromstring(xml)
    items = []
    for node in root.iter():
        if _local(node.tag) not in ("item", "entry"):
            continue
        f = {}
        for child in node:
            name = _local(child.tag)
            if name == "link":
                f.setdefault("link", (child.get("href") or child.text or "").strip())
            elif name in ("title", "description", "summary", "content", "encoded", "pubDate", "published", "updated", "date"):
                f.setdefault(name, "".join(child.itertext()))
        title = _text(f.get("title"), 220)
        link = f.get("link", "")
        if not title or not link.startswith(("https://", "http://")):
            continue
        summary = _text(f.get("description") or f.get("summary") or f.get("encoded") or f.get("content"), 320)
        item = {"id": hashlib.sha1(link.encode()).hexdigest()[:16], "source": source, "title": title,
                "link": link, "summary": summary,
                "ts": _date(f.get("pubDate") or f.get("published") or f.get("updated") or f.get("date")),
                **analyze(title, summary, source)}
        if item["country"]:  # position au centre du pays, légèrement décalée pour la carte
            item["country"]["lat"], item["country"]["lon"] = incidents.jitter(item["id"], item["country"]["lat"], item["country"]["lon"])
        items.append(item)
    return items


def _download(url: str) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0 (compatible; soc-dashboard-news/1.0)",
                                               "Accept": "application/rss+xml, application/atom+xml, application/xml, text/xml"})
    with urllib.request.urlopen(req, timeout=15) as r:
        data = r.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise ValueError("flux trop volumineux")
    return data


# --------------------------------------------------------------- cache
_lock = threading.Lock()
_state = {"items": [], "fetched": 0.0, "running": False, "errors": {}}


def _refresh():
    items, errors = {}, {}
    for source, url in feeds():
        try:
            for it in parse(_download(url), source):
                items.setdefault(it["id"], it)
        except Exception as e:  # un flux en panne ne bloque pas les autres
            errors[source + " · " + url.split("/")[2]] = str(e)[:120]
    ranked = sorted(items.values(), key=lambda i: i["ts"], reverse=True)[:150]
    with _lock:
        if ranked or not _state["items"]:
            _state["items"] = ranked
        _state["errors"] = errors
        _state["fetched"] = time.time()
        _state["running"] = False


HISTORY = incidents.history()


def latest(limit: int = 60) -> dict:
    """Renvoie le cache immédiatement et relance une mise à jour en arrière-plan s'il est périmé.
    Les incidents historiques sont toujours ajoutés après l'actualité (disponibles même hors ligne)."""
    if not ENABLED:
        return {"enabled": False, "items": HISTORY, "errors": {}, "fetched": None, "loading": False}
    with _lock:
        stale = time.time() - _state["fetched"] > REFRESH
        if stale and not _state["running"]:
            _state["running"] = True
            threading.Thread(target=_refresh, name="news-refresh", daemon=True).start()
        fetched = _state["fetched"]
        return {"enabled": True, "items": _state["items"][:limit] + HISTORY, "errors": dict(_state["errors"]),
                "loading": _state["running"] and not _state["items"],
                "fetched": datetime.fromtimestamp(fetched, timezone.utc).isoformat(timespec="seconds") if fetched else None}
