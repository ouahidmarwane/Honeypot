"""Console d'analyse SOC du honeypot (Flask). Lecture seule de la base SQLite.

Lancer :  HP_DASH_PASSWORD=... python -m dashboard.app
Démo   :  python scripts/seed_demo.py  puis  HP_DATA_DIR=./data-demo ...
Exposé uniquement sur 127.0.0.1 : y accéder via un tunnel SSH.
"""
import csv
import hmac
import io
import ipaddress
import json
import math
import os
import re
import shutil
import sqlite3
import threading
import time
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import quote as _urlquote

from flask import Flask, Response, abort, g, jsonify, redirect, render_template, request
from flask import session as login_session  # renommé : la route /session/<sid> définit déjà une fonction session()

from honeypot import config
from honeypot.mitre import CATALOG

from . import demo_live, geo, news

app = Flask(__name__)
DASH_USER = os.getenv("HP_DASH_USER", "analyst")
DASH_PASSWORD = os.getenv("HP_DASH_PASSWORD")

# Session signée : la clé est dérivée du mot de passe (stable entre instances serverless, sans secret
# supplémentaire) sauf si HP_DASH_SECRET est fourni. Changer le mot de passe invalide toutes les sessions.
app.secret_key = os.getenv("HP_DASH_SECRET") or hmac.new((DASH_PASSWORD or "").encode(), b"hp-session-v1", "sha256").hexdigest()
app.config.update(
    SESSION_COOKIE_NAME="hp_session",
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=bool(os.getenv("VERCEL")) or os.getenv("HP_DASH_SECURE_COOKIE", "").lower() in ("1", "true", "yes"),
    PERMANENT_SESSION_LIFETIME=timedelta(hours=12),
)
PUBLIC_PATHS = ("/login", "/static/")
LOGIN_MAX_FAILS, LOGIN_WINDOW = 5, 600  # 5 échecs par IP sur 10 min (par instance : frein, pas garantie)
_login_fails: dict[str, list[float]] = {}

TACTICS = ["Reconnaissance", "Initial Access", "Execution", "Persistence", "Privilege Escalation",
           "Defense Evasion", "Credential Access", "Discovery", "Lateral Movement",
           "Command and Control", "Impact"]
TACTIC_FR = {
    "Reconnaissance": "Reconnaissance", "Initial Access": "Accès initial", "Execution": "Exécution",
    "Persistence": "Persistance", "Privilege Escalation": "Élévation de privilèges",
    "Defense Evasion": "Évasion des défenses", "Credential Access": "Accès aux identifiants",
    "Discovery": "Découverte", "Lateral Movement": "Mouvement latéral",
    "Command and Control": "Commande et contrôle", "Impact": "Impact",
}
RANGES = {"24h": (1, "24 h"), "7d": (7, "7 jours"), "14d": (14, "14 jours"), "all": (None, "Tout")}
SERVICES = ["ssh", "telnet", "http", "ftp"]


# ------------------------------------------------------- sources isolées
# Chaque source a son propre dossier (base, IA, quarantaine) : aucune donnée n'est jamais mélangée.
SOURCE_LABELS = {"honeypot": "Honeypot", "vms": "VMs", "demo": "Démo"}
SOURCE_HELP = {"honeypot": "Attaques réelles captées par les services leurres",
               "vms": "Activité réelle observée dans les VMs leurres",
               "demo": "Données fictives de démonstration"}


def _sources() -> dict[str, Path]:
    env = os.getenv("HP_DASH_SOURCES")  # ex. "honeypot=/data,vms=/data-vms,demo=/data-demo"
    if env:
        out = {}
        for part in env.split(","):
            if "=" in part:
                k, v = part.split("=", 1)
                out[k.strip()] = Path(v.strip()).resolve()
        return out
    if os.getenv("VERCEL"):
        tmp_base = Path("/tmp")
        return {"honeypot": Path(os.getenv("HP_DATA_DIR", tmp_base / "hp-data")).resolve(),
                "vms": Path(os.getenv("HP_VM_DATA_DIR", tmp_base / "hp-vms")).resolve(),
                "demo": Path(os.getenv("HP_DEMO_DATA_DIR", tmp_base / "hp-demo")).resolve()}
    base = config.DATA_DIR.parent
    return {"honeypot": config.DATA_DIR,
            "vms": Path(os.getenv("HP_VM_DATA_DIR", base / "data-vms")).resolve(),
            "demo": Path(os.getenv("HP_DEMO_DATA_DIR", base / "data-demo")).resolve()}


SOURCES = _sources()


def source() -> str:
    """Source choisie (cookie), sinon la première qui contient des données."""
    if "src" not in g:
        chosen = request.cookies.get("hp_src")
        if chosen not in SOURCES:
            fallback = "demo" if os.getenv("VERCEL") and "demo" in SOURCES else next(iter(SOURCES))
            chosen = next((k for k, p in SOURCES.items() if (p / "honeypot.db").exists()), fallback)
        g.src = chosen
    return g.src


def src_dir() -> Path:
    return SOURCES[source()]


def src_db() -> Path:
    return src_dir() / "honeypot.db"


@app.route("/source/<name>")
def switch_source(name):
    if name not in SOURCES:
        abort(404)
    back = request.args.get("next", "/")
    if not back.startswith("/") or back.startswith("//"):
        back = "/"
    # les pages de détail (session, fichier, IP) n'existent pas dans l'autre source : retour à la page de liste
    for prefix, target in (("/session/", "/sessions"), ("/file/", "/files"), ("/attacker/", "/attackers")):
        if back.startswith(prefix):
            back = target
    resp = redirect(back)
    resp.set_cookie("hp_src", name, max_age=86400 * 365, httponly=True, samesite="Strict")
    return resp


# ---------------------------------------------------------------- base
def db() -> sqlite3.Connection:
    if "db" not in g:
        g.db = sqlite3.connect(f"file:{src_db()}?mode=ro", uri=True)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def _close(_exc):
    conn = g.pop("db", None)
    if conn:
        conn.close()


def q(sql, args=()):
    return db().execute(sql, args).fetchall()


def q1(sql, args=()):
    row = db().execute(sql, args).fetchone()
    return (row[0] if row else 0) or 0


_seed_lock = threading.Lock()


def _ensure_vercel_demo() -> None:
    """Génère la démo dans /tmp au premier appel d'une instance Vercel.

    Écriture atomique : la base est construite dans un dossier temporaire puis renommée, sous verrou.
    Sinon, les requêtes simultanées du premier chargement (page, favicon…) liraient une base à moitié
    écrite, ou une seconde génération effacerait le dossier pendant que la première l'utilise.
    """
    if not os.getenv("VERCEL") or source() != "demo":
        return
    demo_dir = SOURCES["demo"]
    if (demo_dir / "honeypot.db").exists():
        return
    with _seed_lock:
        if (demo_dir / "honeypot.db").exists():
            return
        work = demo_dir.with_name(f"{demo_dir.name}.build-{os.getpid()}")
        try:
            from scripts.seed_demo import main as seed_demo
            seed_demo(work)
            shutil.rmtree(demo_dir, ignore_errors=True)  # reste éventuel d'une génération interrompue
            os.replace(work, demo_dir)
        except Exception:
            app.logger.exception("Génération de la démo impossible dans %s", demo_dir)
            shutil.rmtree(work, ignore_errors=True)


def _check_credentials(user: str, password: str) -> bool:
    # les deux comparaisons sont toujours faites : pas d'indice par le temps de réponse
    ok_user = hmac.compare_digest((user or "").encode(), DASH_USER.encode())
    ok_pass = hmac.compare_digest((password or "").encode(), (DASH_PASSWORD or "").encode())
    return ok_user and ok_pass


def _session_tag() -> str:
    """Empreinte liée au compte : une session ouverte avant un changement de mot de passe n'est plus valide."""
    return hmac.new(app.secret_key.encode(), f"{DASH_USER}:{DASH_PASSWORD}".encode(), "sha256").hexdigest()[:32]


def logged_in() -> bool:
    if hmac.compare_digest(str(login_session.get("auth", "")), _session_tag()):
        return True
    a = request.authorization  # Basic Auth toujours acceptée pour les scripts (curl, exports), sans fenêtre du navigateur
    return bool(a and _check_credentials(a.username, a.password))


def _safe_next(target: str | None) -> str:
    if not target or not target.startswith("/") or target.startswith("//") or target.startswith("/login"):
        return "/"
    return target


@app.before_request
def auth():
    if not DASH_PASSWORD:
        return Response("HP_DASH_PASSWORD non défini : dashboard désactivé", 503)
    if request.path.startswith(PUBLIC_PATHS):
        return None
    if not logged_in():
        if request.path.startswith(("/api/", "/export/")) or request.method not in ("GET", "HEAD"):
            return jsonify(error="authentification requise"), 401
        return redirect("/login?next=" + _urlquote(request.full_path.rstrip("?")))
    _ensure_vercel_demo()
    # source VMs encore vide : la page Capteurs reste accessible pour déclarer la première VM
    if not request.path.startswith(("/source/", "/static/", "/sensors")) and not src_db().exists():
        return render_template("empty.html"), 200
    # capteur simulé de la démo : génère les attaques dues depuis la dernière requête
    if source() == "demo" and not request.path.startswith("/static/") and src_db().exists():
        try:
            demo_live.tick(src_db())
        except sqlite3.OperationalError:
            pass  # base verrouillée ou en lecture seule : la page s'affiche quand même


# Content-Security-Policy : aucun script inline ni tiers non listé. Défense en profondeur contre une injection
# venant des données des attaquants ou des flux RSS (tout est déjà échappé à l'affichage).
CSP = "; ".join([
    "default-src 'self'",
    "script-src 'self' https://cdn.jsdelivr.net",              # d3 / topojson si pas copiés en local
    "connect-src 'self' https://cdn.jsdelivr.net",             # fond de carte
    "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com",  # attributs style= des gabarits
    "font-src 'self' https://fonts.gstatic.com",
    "img-src 'self' data: https://www.google.com https://*.gstatic.com https://flagcdn.com",  # logos, drapeaux
    "object-src 'none'", "base-uri 'none'", "form-action 'self'", "frame-ancestors 'none'",
])


@app.after_request
def security_headers(resp):
    resp.headers.setdefault("Content-Security-Policy", CSP)
    resp.headers.setdefault("X-Content-Type-Options", "nosniff")
    resp.headers.setdefault("Referrer-Policy", "no-referrer")
    resp.headers.setdefault("X-Frame-Options", "DENY")
    return resp


def now():
    return datetime.now(timezone.utc).replace(microsecond=0)


def iso(t):
    return t.isoformat(timespec="seconds")


def period():
    key = request.args.get("r", "7d")
    if key not in RANGES:
        key = "7d"
    days = RANGES[key][0]
    if days is None:
        first = q1("SELECT MIN(ts) FROM auth") or iso(now() - timedelta(days=1))
        start = datetime.fromisoformat(first)
        return key, start, None, None
    end = now()
    start = end - timedelta(days=days)
    return key, start, start - timedelta(days=days), start


@app.context_processor
def globals_():
    last = None
    if src_db().exists():
        last = q1("SELECT MAX(ts) FROM (SELECT MAX(ts) ts FROM auth UNION ALL SELECT MAX(ts) FROM http_requests "
                  "UNION ALL SELECT MAX(ts) FROM commands)") or None
    fresh = bool(last) and (now() - datetime.fromisoformat(last)) < timedelta(minutes=15)
    demo_running = None
    if source() == "demo":  # en démo, l'état du capteur est celui choisi par l'utilisateur
        demo_running = fresh = demo_live.is_running(src_db())
    sources = [{"key": k, "label": SOURCE_LABELS.get(k, k), "help": SOURCE_HELP.get(k, ""),
                "ready": (p / "honeypot.db").exists()} for k, p in SOURCES.items()]
    return {"RANGES": RANGES, "TACTIC_FR": TACTIC_FR, "request": request, "SOURCES": sources,
            "SRC": source(), "SRC_LABEL": SOURCE_LABELS.get(source(), source()),
            "sensor": {"last": last, "fresh": fresh, "demo_running": demo_running}, "csrf": csrf_token()}


@app.template_filter("pct")
def pct(value, maximum):
    return 0 if not maximum else max(1.5, round(100 * (value or 0) / maximum, 1))


@app.template_filter("num")
def num(v):
    return f"{int(v or 0):,}".replace(",", " ")


@app.template_filter("hm")
def hm(ts):
    return (ts or "")[11:16]


@app.template_filter("day")
def day(ts):
    if not ts:
        return ""
    d = datetime.fromisoformat(ts)
    mois = ["janv.", "févr.", "mars", "avr.", "mai", "juin", "juil.", "août", "sept.", "oct.", "nov.", "déc."]
    return f"{d.day} {mois[d.month - 1]} {d:%H:%M}"


@app.template_filter("ago")
def ago(ts):
    if not ts:
        return "jamais"
    s = int((now() - datetime.fromisoformat(ts)).total_seconds())
    if s < 60:
        return f"il y a {s} s"
    if s < 3600:
        return f"il y a {s // 60} min"
    if s < 86400:
        return f"il y a {s // 3600} h"
    return f"il y a {s // 86400} j"


@app.template_filter("dur")
def dur(pair):
    a, b = pair
    if not a or not b:
        return "—"
    s = int((datetime.fromisoformat(b) - datetime.fromisoformat(a)).total_seconds())
    return f"{s // 60} min {s % 60:02d} s" if s >= 60 else f"{s} s"


def delta(cur, prev, label):
    """Variation lisible. En dessous de 10 sur la période précédente, un pourcentage n'a pas de sens :
    on affiche alors la valeur précédente brute."""
    if prev is None:
        return None
    if prev < 10:
        return {"txt": f"{prev}", "rest": f"les {label} précédents", "dir": "flat"}
    p = round(100 * (cur - prev) / prev)
    return {"txt": f"{'+' if p > 0 else ''}{p} %", "rest": f"vs {label} précédents",
            "dir": "up" if p > 0 else "down" if p < 0 else "flat"}


# ------------------------------------------------------------ analyses
def technique_counts(since=None, until=None, ip=None):
    where, args = [], []
    if since:
        where.append("ts >= ?"); args.append(iso(since))
    if until:
        where.append("ts < ?"); args.append(iso(until))
    if ip:
        where.append("src_ip = ?"); args.append(ip)
    w = ("WHERE " + " AND ".join(where)) if where else ""
    rows = q(f"SELECT technique_id, COUNT(*) n, COUNT(DISTINCT src_ip) ips, MAX(ts) last FROM techniques {w} "
             "GROUP BY technique_id ORDER BY n DESC", tuple(args))
    out = []
    for r in rows:
        t = CATALOG.get(r["technique_id"])
        out.append({"id": r["technique_id"], "name": t.name if t else r["technique_id"],
                    "tactic": t.tactic if t else "Other", "n": r["n"], "ips": r["ips"], "last": r["last"]})
    return out


def matrix(techs):
    """Toutes les techniques du catalogue, groupées par tactique, avec leur volume (0 = non observée)."""
    seen = {t["id"]: t for t in techs}
    cols = {t: [] for t in TACTICS}
    for tid, te in sorted(CATALOG.items()):
        if te.tactic in cols:
            s = seen.get(tid, {})
            cols[te.tactic].append({"id": tid, "name": te.name, "n": s.get("n", 0), "ips": s.get("ips", 0)})
    for c in cols.values():
        c.sort(key=lambda x: -x["n"])
    return cols


PROFILE_RULES = [
    ("Mineur de cryptomonnaie", lambda s, t: "T1496" in t),
    ("Opérateur humain", lambda s, t: "T1021.004" in t or "T1136.001" in t),
    ("Botnet IoT (Mirai)", lambda s, t: "telnet" in s["services"] and "T1105" in t),
    ("Persistance par clé SSH", lambda s, t: "T1098.004" in t),
    ("Dropper", lambda s, t: "T1105" in t),
    ("Exploitation web", lambda s, t: "T1190" in t),
    ("Intrusion et reconnaissance", lambda s, t: s["ok"] > 0),
    ("Brute-force", lambda s, t: s["auths"] > 0),
    ("Scanner web", lambda s, t: s["http"] > 0),
]


def profile(stats, techs):
    for label, rule in PROFILE_RULES:
        if rule(stats, techs):
            return label
    return "Connexion seule"


def score(s, techs):
    """Score de menace 0-100 : intrusion, commandes, malwares et diversité des techniques pèsent plus que le volume."""
    raw = (min(s["auths"], 50) * 0.4 + s["ok"] * 8 + min(s["cmds"], 40) * 1.2 + s["files"] * 10
           + len(techs) * 4 + min(s["http"], 30) * 0.3)
    # échelle progressive : distingue encore les attaquants très actifs au lieu de tout plafonner à 100
    return round(100 * (1 - math.exp(-raw / 70)))


def attackers(since=None, limit=None, ip=None):
    args = (iso(since),) if since else ()
    w = "WHERE ts >= ?" if since else ""
    stats = defaultdict(lambda: {"auths": 0, "ok": 0, "cmds": 0, "files": 0, "http": 0, "sessions": 0,
                                 "services": set(), "first": None, "last": None})

    def bump(ip_, key, n, first, last, service=None):
        s = stats[ip_]
        s[key] += n
        if service:
            s["services"].add(service)
        s["first"] = min(filter(None, [s["first"], first]))
        s["last"] = max(filter(None, [s["last"], last]))

    for r in q(f"SELECT src_ip, service, COUNT(*) n, SUM(success) ok, MIN(ts) a, MAX(ts) b FROM auth {w} GROUP BY src_ip, service", args):
        bump(r["src_ip"], "auths", r["n"], r["a"], r["b"], r["service"])
        stats[r["src_ip"]]["ok"] += r["ok"] or 0
    for r in q(f"SELECT src_ip, COUNT(*) n, MIN(ts) a, MAX(ts) b FROM commands {w} GROUP BY src_ip", args):
        bump(r["src_ip"], "cmds", r["n"], r["a"], r["b"])
    for r in q(f"SELECT src_ip, COUNT(DISTINCT sha256) n, MIN(ts) a, MAX(ts) b FROM files {w} GROUP BY src_ip", args):
        bump(r["src_ip"], "files", r["n"], r["a"], r["b"])
    for r in q(f"SELECT src_ip, COUNT(*) n, MIN(ts) a, MAX(ts) b FROM http_requests {w} GROUP BY src_ip", args):
        bump(r["src_ip"], "http", r["n"], r["a"], r["b"], "http")
    for r in q(f"SELECT src_ip, service, COUNT(*) n FROM sessions {w.replace('ts', 'start_ts')} GROUP BY src_ip, service", args):
        stats[r["src_ip"]]["sessions"] += r["n"]
        stats[r["src_ip"]]["services"].add(r["service"])

    tech_by_ip = defaultdict(set)
    for r in q(f"SELECT DISTINCT src_ip, technique_id FROM techniques {w}", args):
        tech_by_ip[r["src_ip"]].add(r["technique_id"])

    out = []
    for ip_, s in stats.items():
        if ip and ip_ != ip:
            continue
        t = tech_by_ip[ip_]
        out.append({"ip": ip_, **s, "services": sorted(s["services"], key=lambda x: SERVICES.index(x) if x in SERVICES else 9),
                    "techniques": sorted(t), "profile": profile(s, t), "score": score(s, t),
                    "net": ".".join(ip_.split(".")[:3]) + ".0/24" if ip_.count(".") == 3 else ip_})
    out.sort(key=lambda x: (-x["score"], -(x["auths"] + x["http"])))
    return out[:limit] if limit else out


def kill_chain(since):
    """Entonnoir : combien d'IP distinctes atteignent chaque étape de l'attaque."""
    a = (iso(since),)
    steps = [
        ("Contact", "Toute IP ayant ouvert une session ou envoyé une requête",
         q1("SELECT COUNT(DISTINCT ip) FROM (SELECT src_ip ip FROM sessions WHERE start_ts>=? UNION SELECT src_ip FROM http_requests WHERE ts>=?)", a + a)),
        ("Tentative d'accès", "IP ayant essayé au moins un identifiant",
         q1("SELECT COUNT(DISTINCT src_ip) FROM auth WHERE ts>=?", a)),
        ("Intrusion", "IP ayant obtenu un shell (identifiant accepté)",
         q1("SELECT COUNT(DISTINCT src_ip) FROM auth WHERE success=1 AND ts>=? AND service!='http'", a)),
        ("Exécution", "IP ayant tapé au moins une commande",
         q1("SELECT COUNT(DISTINCT src_ip) FROM commands WHERE ts>=?", a)),
        ("Dépôt d'outil", "IP ayant téléchargé, uploadé ou écrit un fichier",
         q1("SELECT COUNT(DISTINCT src_ip) FROM files WHERE ts>=?", a)),
        ("Persistance", "IP ayant tenté de rester : clé SSH, cron, compte, service",
         q1("SELECT COUNT(DISTINCT src_ip) FROM techniques WHERE ts>=? AND technique_id IN ('T1098.004','T1053.003','T1136.001','T1543.002','T1098')", a)),
    ]
    return [{"label": l, "help": h, "n": n} for l, h, n in steps]


def timeline(start, end, key):
    """Séries temporelles : tentatives d'accès (neutre) et commandes post-intrusion (accent)."""
    hours = {"24h": 1, "7d": 3, "14d": 6}.get(key, 24)  # taille d'un intervalle
    a = (iso(start),)

    def bucket(table):
        out = Counter()
        for r in q(f"SELECT substr(ts,1,13) k, COUNT(*) FROM {table} WHERE ts>=? GROUP BY k", a):
            t = datetime.fromisoformat(r[0] + ":00:00+00:00")
            out[t.replace(hour=t.hour - t.hour % hours) if hours < 24 else t.replace(hour=0)] += r[1]
        return out

    auths, cmds, http = bucket("auth"), bucket("commands"), bucket("http_requests")
    files = [{"t": r["ts"], "sha": r["sha256"], "type": r["filetype"]}
             for r in q("SELECT MIN(ts) ts, sha256, filetype FROM files GROUP BY sha256 HAVING MIN(ts)>=?", a)]
    pts = []
    t = start.replace(minute=0, second=0)
    t = t.replace(hour=t.hour - t.hour % hours) if hours < 24 else t.replace(hour=0)
    while t <= end:
        pts.append({"t": iso(t), "auth": auths.get(t, 0), "cmd": cmds.get(t, 0), "http": http.get(t, 0)})
        t += timedelta(hours=hours)
    unit = {1: "heure", 3: "tranche de 3 heures", 6: "tranche de 6 heures"}.get(hours, "journée")
    return {"points": pts, "files": files, "unit": unit, "hourly": hours < 24}


def events(limit=40, since_id=None):
    """Flux unifié des derniers événements (auth, commandes, HTTP, fichiers)."""
    rows = q("""
        SELECT * FROM (
          SELECT 'auth' kind, ts, src_ip ip, service, username || ' / ' || COALESCE(password,'') detail,
                 success flag, session_id ref FROM auth
          UNION ALL SELECT 'cmd', ts, src_ip, service, command, 0, session_id FROM commands
          UNION ALL SELECT 'http', ts, src_ip, 'http', method || ' ' || path || CASE WHEN query!='' THEN '?' || query ELSE '' END,
                 CASE WHEN techniques!='' THEN 1 ELSE 0 END, NULL FROM http_requests
          UNION ALL SELECT 'file', ts, src_ip, service, filetype || ' · ' || source, 1, sha256 FROM files
        ) WHERE (? IS NULL OR ts > ?) ORDER BY ts DESC LIMIT ?""", (since_id, since_id, limit))
    return [dict(r) for r in rows]


# ------------------------------------------------------------------ pages
@app.route("/")
def overview():
    key, start, pstart, pend = period()
    a, pa = (iso(start),), (iso(pstart), iso(pend)) if pstart else None

    def kpi(sql_cur, sql_prev):
        cur = q1(sql_cur, a)
        prev = q1(sql_prev, pa) if pa else None
        return cur, delta(cur, prev, RANGES[key][1])

    kpis = [
        ("Tentatives d'accès", *kpi("SELECT COUNT(*) FROM auth WHERE ts>=?",
                                    "SELECT COUNT(*) FROM auth WHERE ts>=? AND ts<?"),
         "Identifiants essayés sur SSH, Telnet, FTP et formulaires web", "neutral"),
        ("Intrusions", *kpi("SELECT COUNT(*) FROM auth WHERE success=1 AND service!='http' AND ts>=?",
                            "SELECT COUNT(*) FROM auth WHERE success=1 AND service!='http' AND ts>=? AND ts<?"),
         "Connexions acceptées : l'attaquant obtient le faux shell", "bad"),
        ("IP attaquantes", *kpi("SELECT COUNT(DISTINCT ip) FROM (SELECT src_ip ip FROM auth WHERE ts>=?1 UNION SELECT src_ip FROM http_requests WHERE ts>=?1)",
                                "SELECT COUNT(DISTINCT ip) FROM (SELECT src_ip ip FROM auth WHERE ts>=?1 AND ts<?2 UNION SELECT src_ip FROM http_requests WHERE ts>=?1 AND ts<?2)"),
         "Adresses sources distinctes", "neutral"),
        ("Commandes", *kpi("SELECT COUNT(*) FROM commands WHERE ts>=?",
                           "SELECT COUNT(*) FROM commands WHERE ts>=? AND ts<?"),
         "Commandes tapées après intrusion", "neutral"),
        ("Malwares uniques", *kpi("SELECT COUNT(*) FROM (SELECT sha256 FROM files GROUP BY sha256 HAVING MIN(ts)>=?)",
                                  "SELECT COUNT(*) FROM (SELECT sha256 FROM files GROUP BY sha256 HAVING MIN(ts)>=? AND MIN(ts)<?)"),
         "Fichiers jamais vus avant cette période (hash SHA-256)", "neutral"),
        ("Exploits web", *kpi("SELECT COUNT(*) FROM http_requests WHERE techniques LIKE '%T1190%' AND ts>=?",
                              "SELECT COUNT(*) FROM http_requests WHERE techniques LIKE '%T1190%' AND ts>=? AND ts<?"),
         "Requêtes HTTP contenant une charge d'exploitation", "neutral"),
    ]
    techs = technique_counts(start)
    services = {s: q1("SELECT COUNT(*) FROM sessions WHERE service=? AND start_ts>=?", (s, iso(start))) for s in SERVICES}
    services["http"] = q1("SELECT COUNT(*) FROM http_requests WHERE ts>=?", a)
    return render_template(
        "overview.html", key=key, kpis=kpis,
        tl=timeline(start, now(), key), chain=kill_chain(start),
        matrix=matrix(techs), tech_max=max((t["n"] for t in techs), default=0), techs=techs[:8],
        top=attackers(start, 8), services=services, feed=events(14),
        profiles=Counter(x["profile"] for x in attackers(start)).most_common(),
        ai_meta=ai_meta(), ai_recs=ai_result("recommendations")[:3],
        ai_new=[c for c in ai_result("campaigns") if c["is_new"]][:3],
    )


@app.route("/attackers")
def attackers_page():
    key, start, *_ = period()
    rows = attackers(start)
    nets = Counter(r["net"] for r in rows).most_common(8)
    return render_template("attackers.html", key=key, rows=rows,
                           profiles=Counter(r["profile"] for r in rows).most_common(), nets=nets)


@app.route("/attacker/<ip>")
def attacker(ip):
    found = attackers(ip=ip)
    if not found:
        abort(404)
    a = (ip,)
    per_day = {r["d"]: r["n"] for r in q(
        "SELECT substr(ts,1,10) d, COUNT(*) n FROM (SELECT ts FROM auth WHERE src_ip=?1 UNION ALL "
        "SELECT ts FROM commands WHERE src_ip=?1 UNION ALL SELECT ts FROM http_requests WHERE src_ip=?1) GROUP BY d", a)}
    # fenêtre fixe de 14 jours se terminant aujourd'hui, jours sans activité inclus
    today = now().date()
    days = [{"d": (today - timedelta(days=i)).isoformat(), "n": per_day.get((today - timedelta(days=i)).isoformat(), 0)}
            for i in range(13, -1, -1)]
    return render_template(
        "attacker.html", a=found[0], days=days, techs=technique_counts(ip=ip),
        creds=q("SELECT username, password, method, service, COUNT(*) n, MAX(success) ok FROM auth WHERE src_ip=? "
                "GROUP BY username, password, method ORDER BY n DESC LIMIT 40", a),
        sessions=q("SELECT s.*, (SELECT COUNT(*) FROM commands c WHERE c.session_id=s.id) ncmd FROM sessions s "
                   "WHERE src_ip=? ORDER BY start_ts DESC LIMIT 50", a),
        cmds=q("SELECT command, COUNT(*) n, MAX(techniques) techniques FROM commands WHERE src_ip=? GROUP BY command ORDER BY MIN(id) LIMIT 80", a),
        files=q("SELECT sha256, filetype, source, method, MIN(ts) ts, MAX(size) size FROM files WHERE src_ip=? GROUP BY sha256", a),
        http=q("SELECT * FROM http_requests WHERE src_ip=? ORDER BY id DESC LIMIT 40", a),
    )


@app.route("/credentials")
def credentials():
    key, start, *_ = period()
    a = (iso(start),)
    pw = q("SELECT password, COUNT(*) n FROM auth WHERE method='password' AND ts>=? GROUP BY password", a)
    lengths, classes = Counter(), Counter()
    for r in pw:
        p = r["password"] or ""
        lengths[min(len(p), 16)] += r["n"]
        cls = ("Chiffres seulement" if p.isdigit() else "Minuscules seulement" if p.isalpha() and p.islower()
               else "Lettres seulement" if p.isalpha() else "Lettres et chiffres" if p.isalnum()
               else "Avec symboles" if p else "Vide")
        classes[cls] += r["n"]
    total = sum(lengths.values())
    return render_template(
        "credentials.html", key=key, total=total,
        users=q("SELECT username k, COUNT(*) n FROM auth WHERE method='password' AND ts>=? GROUP BY username ORDER BY n DESC LIMIT 15", a),
        passwords=q("SELECT password k, COUNT(*) n FROM auth WHERE method='password' AND ts>=? GROUP BY password ORDER BY n DESC LIMIT 15", a),
        combos=q("SELECT username, password, COUNT(*) n, COUNT(DISTINCT src_ip) ips, SUM(success) ok FROM auth "
                 "WHERE method='password' AND ts>=? GROUP BY username, password ORDER BY n DESC LIMIT 20", a),
        lengths=[(k, lengths.get(k, 0)) for k in range(0, 17)], classes=classes.most_common(),
        by_service=q("SELECT service k, COUNT(*) n, SUM(success) ok, COUNT(DISTINCT src_ip) ips FROM auth WHERE ts>=? GROUP BY service ORDER BY n DESC", a),
        keys=q("SELECT password k, COUNT(*) n, COUNT(DISTINCT src_ip) ips FROM auth WHERE method='publickey' AND ts>=? GROUP BY password ORDER BY n DESC LIMIT 10", a),
        clients=q("SELECT client_version k, COUNT(*) n FROM sessions WHERE client_version IS NOT NULL AND start_ts>=? GROUP BY k ORDER BY n DESC LIMIT 10", a),
    )


@app.route("/sessions")
def sessions():
    key, start, *_ = period()
    svc = request.args.get("service", "")
    only_auth = request.args.get("auth") == "1"
    where = ["s.start_ts >= ?"]
    args = [iso(start)]
    if svc in SERVICES:
        where.append("s.service = ?"); args.append(svc)
    if only_auth:
        where.append("s.authenticated = 1")
    rows = q("SELECT s.*, (SELECT COUNT(*) FROM commands c WHERE c.session_id=s.id) ncmd, "
             "(SELECT COUNT(*) FROM files f WHERE f.session_id=s.id) nfiles, "
             "(SELECT COUNT(DISTINCT technique_id) FROM techniques t WHERE t.session_id=s.id AND t.technique_id NOT IN ('T1110.001','T1078')) ntech "
             f"FROM sessions s WHERE {' AND '.join(where)} ORDER BY ncmd > 0 DESC, s.start_ts DESC LIMIT 400", tuple(args))
    return render_template("sessions.html", key=key, rows=rows, svc=svc, only_auth=only_auth)


@app.route("/session/<sid>")
def session(sid):
    s = q("SELECT * FROM sessions WHERE id=?", (sid,))
    if not s:
        abort(404)
    cmds = [dict(r) for r in q("SELECT ts, command, techniques FROM commands WHERE session_id=? ORDER BY id", (sid,))]
    for c in cmds:
        c["tech"] = [{"id": t, "name": CATALOG[t].name if t in CATALOG else t} for t in (c["techniques"] or "").split(",") if t]
    return render_template(
        "session.html", s=s[0], cmds=cmds,
        auths=q("SELECT * FROM auth WHERE session_id=? ORDER BY id", (sid,)),
        files=q("SELECT * FROM files WHERE session_id=? ORDER BY id", (sid,)),
        techs=sorted({(x["id"], x["name"]) for c in cmds for x in c["tech"]}),
        ai=ai_session(sid), vm=vm_activity(sid),
        user=s[0]["username"] or "root", host=config.HOSTNAME,
    )


@app.route("/files")
def files():
    rows = q("SELECT sha256, MIN(ts) first_seen, MAX(ts) last_seen, COUNT(*) n, MAX(size) size, MAX(filetype) filetype, "
             "GROUP_CONCAT(DISTINCT source) sources, COUNT(DISTINCT src_ip) ips, GROUP_CONCAT(DISTINCT method) methods "
             "FROM files GROUP BY sha256 ORDER BY n DESC")
    families = Counter()
    for r in rows:
        families[family(r["filetype"], r["sources"] or "")] += r["n"]
    return render_template("files.html", rows=rows, families=families.most_common(),
                           fam=lambda r: family(r["filetype"], r["sources"] or ""))


def family(ftype: str, sources: str) -> str:
    s = sources.lower()
    if "xmr" in s or "xmrig" in (ftype or "").lower():
        return "Mineur XMRig"
    if "authorized_keys" in s or (ftype or "").startswith("ssh"):
        return "Clé SSH (persistance)"
    if (ftype or "").startswith("ELF"):
        return "Binaire de botnet"
    if (ftype or "").startswith("script"):
        return "Script de téléchargement"
    if ".php" in s:
        return "Webshell PHP"
    return "Autre"


STR_RX = re.compile(rb"[\x20-\x7e]{5,}")
IOC_RX = re.compile(r"(?:https?|ftp|stratum\+tcp)://[^\s'\"<>]+|\b(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?\b")


@app.route("/file/<sha>")
def file_detail(sha):
    if not re.fullmatch(r"[0-9a-f]{64}", sha):
        abort(404)
    rows = q("SELECT * FROM files WHERE sha256=? ORDER BY ts", (sha,))
    if not rows:
        abort(404)
    p = src_dir() / "quarantine" / sha
    data = p.read_bytes() if p.exists() else b""
    hexdump = []
    for off in range(0, min(len(data), 512), 16):
        chunk = data[off:off + 16]
        hexdump.append({"off": f"{off:08x}", "hex": " ".join(f"{b:02x}" for b in chunk),
                        "asc": "".join(chr(b) if 32 <= b < 127 else "·" for b in chunk)})
    # chaînes d'au moins 5 caractères dont 4 alphanumériques (évite le bruit des octets aléatoires)
    strings = [s for s in (m.decode() for m in STR_RX.findall(data))
               if sum(ch.isalnum() for ch in s) >= 4 and (len(s) >= 8 or s.isalnum())][:120]
    iocs = sorted(set(IOC_RX.findall("\n".join(strings))))
    first = rows[0]
    elf = None
    if data[:4] == b"\x7fELF":
        elf = {"class": "32 bits" if data[4] == 1 else "64 bits", "endian": "little-endian" if data[5] == 1 else "big-endian"}
    return render_template("file.html", sha=sha, rows=rows, f=first, size=len(data), hexdump=hexdump,
                           strings=strings, iocs=iocs, elf=elf, fam=family(first["filetype"], first["source"] or ""),
                           is_text=first["filetype"] and (first["filetype"].startswith(("script", "text", "ssh"))),
                           text=data[:4000].decode("utf-8", "replace") if data else "")


@app.route("/http")
def http_view():
    key, start, *_ = period()
    a = (iso(start),)
    only = request.args.get("attacks") == "1"
    cats = Counter()
    for r in q("SELECT techniques FROM http_requests WHERE ts>=? AND techniques!=''", a):
        for t in r["techniques"].split(","):
            cats[t] += 1
    cat_rows = [{"id": k, "name": CATALOG[k].name if k in CATALOG else k, "n": n} for k, n in cats.most_common()]
    uas = q("SELECT user_agent k, COUNT(*) n, COUNT(DISTINCT src_ip) ips FROM http_requests WHERE ts>=? GROUP BY user_agent ORDER BY n DESC LIMIT 10", a)
    return render_template(
        "http.html", key=key, only=only, cats=cat_rows,
        total=q1("SELECT COUNT(*) FROM http_requests WHERE ts>=?", a),
        attacks=q1("SELECT COUNT(*) FROM http_requests WHERE ts>=? AND techniques!=''", a),
        paths=q("SELECT path k, COUNT(*) n, MAX(techniques) t FROM http_requests WHERE ts>=? GROUP BY path ORDER BY n DESC LIMIT 15", a),
        uas=uas,
        rows=q("SELECT * FROM http_requests WHERE ts>=? " + ("AND techniques!='' " if only else "") + "ORDER BY id DESC LIMIT 200", a),
    )


@app.route("/mitre")
def mitre():
    key, start, *_ = period()
    techs = technique_counts(start)
    return render_template("mitre.html", key=key, matrix=matrix(techs), techs=techs,
                           tech_max=max((t["n"] for t in techs), default=0),
                           observed=len(techs), catalog=len(CATALOG))


@app.route("/search")
def search():
    term = request.args.get("q", "").strip()
    res = {"ips": [], "files": [], "cmds": [], "creds": []}
    if len(term) >= 2:
        like = f"%{term}%"
        res["ips"] = q("SELECT DISTINCT src_ip k FROM (SELECT src_ip FROM auth UNION SELECT src_ip FROM http_requests) WHERE src_ip LIKE ? LIMIT 20", (like,))
        res["files"] = q("SELECT DISTINCT sha256, filetype, source FROM files WHERE sha256 LIKE ? OR source LIKE ? LIMIT 20", (term.lower() + "%", like))
        res["cmds"] = q("SELECT command, COUNT(*) n, MIN(session_id) sid FROM commands WHERE command LIKE ? GROUP BY command ORDER BY n DESC LIMIT 30", (like,))
        res["creds"] = q("SELECT username, password, COUNT(*) n FROM auth WHERE username LIKE ? OR password LIKE ? GROUP BY username, password ORDER BY n DESC LIMIT 20", (like, like))
    return render_template("search.html", term=term, res=res)


# ------------------------------------------------------------------- VMs
def has_vm():
    if "has_vm" not in g:
        g.has_vm = src_db().exists() and bool(q1("SELECT COUNT(*) FROM sqlite_master WHERE name='vm_events'"))
    return g.has_vm


def vm_activity(sid):
    """Activité réelle d'une session dans une VM : arbre des processus, réseau, fichiers."""
    if not has_vm():
        return None
    ev = [dict(r) for r in q("SELECT * FROM vm_events WHERE session_id=? ORDER BY ts, id", (sid,))]
    if not ev:
        return None
    procs = [e for e in ev if e["type"] == "exec"]
    owner = (q1("SELECT username FROM sessions WHERE id=?", (sid,)) or "").lower()
    for p in procs:  # en rouge : root (Linux) ou SYSTEM (Windows) depuis un compte non privilégié
        try:
            raw = json.loads(p["raw"] or "{}")
        except ValueError:
            raw = {}
        system = str(raw.get("user") or "").lower().endswith(("\\system", "\\système", "\\systeme")) or raw.get("integrity") == "System"
        p["elevated"] = (p["uid"] == 0 and owner not in ("root", "0")) or (system and not owner.endswith(("\\system", "\\système")))
    pids = {p["pid"] for p in procs}
    children = defaultdict(list)
    for p in procs:
        children[p["ppid"] if p["ppid"] in pids else None].append(p)
    tree, seen = [], set()

    def walk(parent, depth):
        for p in children.get(parent, []):
            if p["id"] in seen:  # PID réutilisés : on évite toute boucle
                continue
            seen.add(p["id"])
            tree.append({**p, "depth": min(depth, 6)})
            if depth < 12:
                walk(p["pid"], depth + 1)

    walk(None, 0)
    return {"tree": tree, "net": [e for e in ev if e["type"] == "net"], "files": [e for e in ev if e["type"] in ("file", "reg")]}


# adresse du collecteur vue depuis la VM : IP de l'hôte sur le réseau virtuel (VMware VMnet8 par défaut)
COLLECTOR_URL = os.getenv("HP_COLLECTOR_PUBLIC_URL", "http://192.168.44.1:8443")
SENSOR_RX = re.compile(r"^[a-z0-9][a-z0-9-]{1,30}$")


def csrf_token() -> str:
    # dérivé du mot de passe : identique pour tous les workers gunicorn, change si le mot de passe change
    return hmac.new((DASH_PASSWORD or "").encode(), b"hp-csrf-v1", "sha256").hexdigest()


def check_csrf():
    origin = request.headers.get("Origin")
    if origin and origin.split("://", 1)[-1] != request.host:
        abort(403)
    if not hmac.compare_digest(request.form.get("csrf", ""), csrf_token()):
        abort(403)


def _client_ip() -> str:
    # derrière Vercel, l'IP du client est la première de X-Forwarded-For ; ailleurs, l'adresse de la connexion
    fwd = request.headers.get("X-Forwarded-For", "") if os.getenv("VERCEL") else ""
    return fwd.split(",")[0].strip() or request.remote_addr or "?"


def _too_many_fails(ip: str) -> bool:
    cutoff = time.monotonic() - LOGIN_WINDOW
    recent = [t for t in _login_fails.get(ip, []) if t > cutoff]
    if recent:
        _login_fails[ip] = recent
    else:
        _login_fails.pop(ip, None)
    return len(recent) >= LOGIN_MAX_FAILS


@app.route("/login", methods=["GET", "POST"])
def login():
    nxt = _safe_next(request.values.get("next"))
    if request.method == "GET":
        if logged_in():
            return redirect(nxt)
        return render_template("login.html", next=nxt, error=None, user="")
    check_csrf()
    ip = _client_ip()
    user = request.form.get("username", "")[:128]
    if _too_many_fails(ip):
        return render_template("login.html", next=nxt, user=user,
                               error="Trop de tentatives. Réessayez dans quelques minutes."), 429
    if not _check_credentials(user, request.form.get("password", "")):
        _login_fails.setdefault(ip, []).append(time.monotonic())
        return render_template("login.html", next=nxt, user=user,
                               error="Identifiant ou mot de passe incorrect."), 401
    _login_fails.pop(ip, None)
    login_session.clear()
    login_session.permanent = True
    login_session["auth"] = _session_tag()
    return redirect(nxt)


@app.route("/logout", methods=["POST"])
def logout():
    check_csrf()
    login_session.clear()
    return redirect("/login")


def _vmstore():
    from collector.ingest import VMStore  # import local : le dashboard n'écrit que via cette action d'administration
    return VMStore(src_dir())


@app.route("/sensors/add", methods=["POST"])
def sensors_add():
    check_csrf()
    if source() != "vms":
        abort(400)
    f = request.form
    name = f.get("name", "").strip().lower()
    vm_ip = f.get("vm_ip", "").strip()
    errors = []
    if not SENSOR_RX.match(name):
        errors.append("Nom invalide : 2 à 31 caractères, minuscules, chiffres et tirets (ex. vm-linux-01)")
    if vm_ip:
        try:
            ipaddress.ip_address(vm_ip)
        except ValueError:
            errors.append("Adresse IP de la VM invalide")
    store = _vmstore()
    try:
        if not errors and store.exists(name) and f.get("replace") != "1":
            errors.append(f"Le capteur « {name} » existe déjà. Cochez « régénérer le jeton » pour le remplacer.")
        if errors:
            return sensors(form=f, errors=errors)
        os_name = f.get("os") if f.get("os") in ("linux", "windows") else "linux"
        token = store.add_sensor(name, os_name,
                                 f.get("vm_name", "").strip()[:80] or None, vm_ip or None,
                                 f.get("snapshot", "").strip()[:80] or None, f.get("notes", "").strip()[:200] or None)
    finally:
        store.close()
    resp = sensors(new={"name": name, "token": token, "os": os_name})
    resp.headers["Cache-Control"] = "no-store"  # le jeton ne doit jamais rester en cache
    return resp


@app.route("/demo/sensor", methods=["POST"])
def demo_sensor():
    """Démarre ou met en veille le capteur simulé de la démo (jamais disponible sur les vraies sources)."""
    check_csrf()
    if source() != "demo" or not src_db().exists():
        abort(400)
    try:
        demo_live.set_running(src_db(), request.form.get("action") == "start")
    except sqlite3.OperationalError as e:
        return Response(f"Impossible de modifier la base de démo ({e}) : vérifiez les droits d'écriture sur data-demo/", 503)
    back = request.form.get("next", "/")
    if not back.startswith("/") or back.startswith("//"):
        back = "/"
    return redirect(back)


@app.route("/sensors/<name>/revoke", methods=["POST"])
def sensors_revoke(name):
    check_csrf()
    if source() != "vms" or not SENSOR_RX.match(name):
        abort(400)
    store = _vmstore()
    try:
        store.revoke(name)
    finally:
        store.close()
    return redirect("/sensors")


@app.route("/sensors")
def sensors(form=None, errors=None, new=None):
    ctx = {"form": form or {}, "errors": errors or [], "new": new, "csrf": csrf_token(),
           "collector_url": COLLECTOR_URL, "is_vms": source() == "vms"}
    if not src_db().exists() or not has_vm():
        return app.make_response(render_template("sensors.html", sensors=[], none=not ctx["is_vms"], empty=True, **ctx))
    rows = [dict(r) for r in q("SELECT * FROM sensors ORDER BY name")]
    for s in rows:
        s["fresh"] = bool(s["last_seen"]) and now() - datetime.fromisoformat(s["last_seen"]) < timedelta(minutes=10)
        s["sessions"] = q1("SELECT COUNT(*) FROM sessions WHERE service=?", (f"vm:{s['name']}",))
        s["by_type"] = {r[0]: r[1] for r in q("SELECT type, COUNT(*) FROM vm_events WHERE sensor=? GROUP BY type", (s["name"],))}
    return app.make_response(render_template(
        "sensors.html", sensors=rows, none=False, empty=False, **ctx,
        net=q("SELECT dst_ip, dst_port, COUNT(*) n, GROUP_CONCAT(DISTINCT exe) exes, MAX(ts) last FROM vm_events "
              "WHERE type='net' GROUP BY dst_ip, dst_port ORDER BY n DESC LIMIT 30"),
        files=q("SELECT path, type, COUNT(*) n, GROUP_CONCAT(DISTINCT exe) exes, MAX(ts) last, MAX(session_id) sid FROM vm_events "
                "WHERE type IN ('file', 'reg') GROUP BY path ORDER BY last DESC LIMIT 30"),
        privesc=q("SELECT t.ts, t.src_ip, t.session_id, t.evidence FROM techniques t WHERE t.technique_id='T1068' ORDER BY t.ts DESC LIMIT 20"),
        bins=q("SELECT exe, COUNT(*) n, COUNT(DISTINCT session_id) sessions FROM vm_events WHERE type='exec' "
               "AND (exe LIKE '/tmp/%' OR exe LIKE '/dev/shm/%' OR exe LIKE '/var/tmp/%' OR exe LIKE '/home/%' "
               r"OR exe LIKE '%\AppData\Local\Temp\%' OR exe LIKE '%\Windows\Temp\%' OR exe LIKE 'C:\Users\Public\%' "
               r"OR exe LIKE '%\Downloads\%' OR exe LIKE 'C:\ProgramData\%') "
               "GROUP BY exe ORDER BY n DESC LIMIT 20"),
    ))


# ------------------------------------------------------------------- IA
def ai_db():
    if "ai" not in g:
        path = src_dir() / "ai.db"
        g.ai = sqlite3.connect(f"file:{path}?mode=ro", uri=True) if path.exists() else None
        if g.ai:
            g.ai.row_factory = sqlite3.Row
    return g.ai


@app.teardown_appcontext
def _close_ai(_exc):
    conn = g.pop("ai", None)
    if conn:
        conn.close()


def ai_meta():
    con = ai_db()
    if not con:
        return None
    return {r["key"]: json.loads(r["value"]) for r in con.execute("SELECT key, value FROM meta")}


def ai_result(key, default=None):
    con = ai_db()
    if not con:
        return default if default is not None else []
    row = con.execute("SELECT json FROM results WHERE key=?", (key,)).fetchone()
    return json.loads(row["json"]) if row else (default if default is not None else [])


def ai_session(sid):
    con = ai_db()
    if not con:
        return None
    r = con.execute("SELECT * FROM sessions WHERE session_id=?", (sid,)).fetchone()
    return {**dict(r), "reasons": json.loads(r["reasons"])} if r else None


@app.route("/ai")
def ai_page():
    meta = ai_meta()
    if not meta:
        return render_template("ai.html", meta=None)
    con = ai_db()
    anomalies = [{**dict(r), "reasons": json.loads(r["reasons"])}
                 for r in con.execute("SELECT * FROM sessions WHERE anomaly=1 ORDER BY score DESC LIMIT 40")]
    camps = ai_result("campaigns")
    for c in camps:
        c["tech"] = [{"id": t, "name": CATALOG[t].name if t in CATALOG else t} for t in c["techniques"]]
    return render_template("ai.html", meta=meta, anomalies=anomalies, campaigns=camps,
                           http=ai_result("http"), novel=ai_result("novel"), rules=ai_result("rules"),
                           points=ai_result("points"),
                           campaigns_min=[{"id": c["id"], "label": c["label"], "size": c["size"], "new": c["is_new"]}
                                          for c in camps])


@app.route("/recommendations")
def recommendations():
    recs = ai_result("recommendations")
    cat = request.args.get("cat", "")
    cats = Counter(r["category"] for r in recs)
    shown = [r for r in recs if not cat or r["category"] == cat]
    return render_template("recommendations.html", meta=ai_meta(), recs=shown, all_count=len(recs),
                           cats=cats, cat=cat, by_prio=Counter(r["priority_label"] for r in recs))


# ------------------------------------------------------------- carte du monde
STATIC = Path(__file__).resolve().parent / "static"
MAP_ASSETS = {  # copie locale (scripts/fetch_geo.py) si présente, sinon CDN
    "d3": ("vendor/d3.min.js", "https://cdn.jsdelivr.net/npm/d3@7/dist/d3.min.js"),
    "topojson": ("vendor/topojson-client.min.js", "https://cdn.jsdelivr.net/npm/topojson-client@3/dist/topojson-client.min.js"),
    "atlas": ("vendor/countries-110m.json", "https://cdn.jsdelivr.net/npm/world-atlas@2/countries-110m.json"),
}


def map_assets():
    return {k: (f"/static/{local}" if (STATIC / local).exists() else cdn) for k, (local, cdn) in MAP_ASSETS.items()}


def geo_event(e: dict):
    loc = geo.locate(e["ip"], source() == "demo")
    return {**e, **loc} if loc else None


@app.route("/map")
def world_map():
    key, start, _, _ = period()
    demo = source() == "demo"
    rows = q("SELECT src_ip, COUNT(*) n, MAX(ts) last, GROUP_CONCAT(DISTINCT svc) svcs FROM ("
             "  SELECT src_ip, start_ts ts, service svc FROM sessions"
             "  UNION ALL SELECT src_ip, ts, 'http' FROM http_requests"
             ") WHERE ts >= ? GROUP BY src_ip ORDER BY n DESC LIMIT 5000", (iso(start),))
    points, countries = {}, {}
    located = total = 0
    for r in rows:
        total += r["n"]
        loc = geo.locate(r["src_ip"], demo)
        if not loc:
            continue
        located += r["n"]
        k = (round(loc["lat"], 1), round(loc["lon"], 1))
        p = points.setdefault(k, {"lat": loc["lat"], "lon": loc["lon"], "city": loc["city"], "country": loc["country"],
                                  "cc": loc["cc"], "n": 0, "ips": 0, "top": r["src_ip"]})
        p["n"] += r["n"]
        p["ips"] += 1
        c = countries.setdefault(loc["cc"], {"k": loc["country"], "cc": loc["cc"], "n": 0, "ips": 0})
        c["n"] += r["n"]
        c["ips"] += 1
    top = sorted(countries.values(), key=lambda c: -c["n"])
    latest = events(1)
    data = {"points": sorted(points.values(), key=lambda p: p["n"]),
            "target": geo.target(demo, config.PUBLIC_IP), "atlas": map_assets()["atlas"],
            "since": latest[0]["ts"] if latest else ""}
    return render_template("map.html", key=key, data=data, countries=top[:15], n_countries=len(top),
                           located=located, total=total, n_points=len(points), assets=map_assets(),
                           geo_ok=demo or geo.available(), demo=demo)


@app.route("/api/news")
def api_news():
    """Veille cyber (presse + CERT-FR), mise en cache côté serveur : ne dépend pas de la source choisie."""
    return jsonify(news.latest(60))


@app.route("/api/map/live")
def api_map_live():
    raw = events(40, request.args.get("since") or None)
    # "last" avance même si aucun événement n'est localisable : ils ne sont pas renvoyés en boucle
    return jsonify({"events": [x for x in map(geo_event, raw) if x], "last": raw[0]["ts"] if raw else None})


# ------------------------------------------------------------------- API
@app.route("/api/live")
def api_live():
    since = request.args.get("since")
    ev = events(30, since)
    return jsonify({"events": ev, "now": iso(now())})


@app.route("/api/technique/<tid>")
def api_technique(tid):
    t = CATALOG.get(tid)
    if not t:
        abort(404)
    ev = q("SELECT evidence, COUNT(*) n, COUNT(DISTINCT src_ip) ips, MAX(ts) last FROM techniques WHERE technique_id=? "
           "GROUP BY evidence ORDER BY n DESC LIMIT 12", (tid,))
    ips = q("SELECT src_ip, COUNT(*) n FROM techniques WHERE technique_id=? GROUP BY src_ip ORDER BY n DESC LIMIT 8", (tid,))
    return jsonify({"id": tid, "name": t.name, "tactic": TACTIC_FR.get(t.tactic, t.tactic),
                    "url": f"https://attack.mitre.org/techniques/{tid.replace('.', '/')}/",
                    "total": q1("SELECT COUNT(*) FROM techniques WHERE technique_id=?", (tid,)),
                    "evidence": [dict(r) for r in ev], "ips": [dict(r) for r in ips]})


@app.route("/export/attack-layer.json")
def attack_layer():
    """Couche importable dans MITRE ATT&CK Navigator."""
    techs = technique_counts()
    mx = max((t["n"] for t in techs), default=1)
    layer = {
        "name": "Honeypot - techniques observées",
        "versions": {"attack": "16", "navigator": "5.1.0", "layer": "4.5"},
        "domain": "enterprise-attack",
        "description": "Généré automatiquement depuis les observations du honeypot",
        "techniques": [{"techniqueID": t["id"], "score": t["n"], "comment": f"{t['n']} occurrences, {t['ips']} IP"}
                       for t in techs],
        "gradient": {"colors": ["#1d2a22", "#3f9a63", "#7ef0a4"], "minValue": 0, "maxValue": mx},
        "legendItems": [],
    }
    return Response(json.dumps(layer, indent=2, ensure_ascii=False), mimetype="application/json",
                    headers={"Content-Disposition": "attachment; filename=attack-layer.json"})


@app.route("/export/iocs.csv")
def iocs():
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["type", "value", "first_seen", "last_seen", "count"])
    for r in q("SELECT src_ip v, MIN(ts) a, MAX(ts) b, COUNT(*) n FROM auth GROUP BY src_ip ORDER BY n DESC"):
        w.writerow(["ip", r["v"], r["a"], r["b"], r["n"]])
    for r in q("SELECT sha256 v, MIN(ts) a, MAX(ts) b, COUNT(*) n FROM files GROUP BY sha256"):
        w.writerow(["sha256", r["v"], r["a"], r["b"], r["n"]])
    for r in q("SELECT source v, MIN(ts) a, MAX(ts) b, COUNT(*) n FROM files WHERE method='download' GROUP BY source"):
        w.writerow(["url", r["v"], r["a"], r["b"], r["n"]])
    return Response(buf.getvalue(), mimetype="text/csv",
                    headers={"Content-Disposition": "attachment; filename=iocs.csv"})


if __name__ == "__main__":
    if not DASH_PASSWORD:
        raise SystemExit("Définissez HP_DASH_PASSWORD avant de lancer le dashboard.")
    app.run(host=os.getenv("HP_DASH_HOST", "127.0.0.1"), port=int(os.getenv("HP_DASH_PORT", "5000")))
