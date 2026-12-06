"""Exécute une analyse complète et écrit les résultats dans data/ai.db (base séparée)."""
import json
import logging
import os
import sqlite3
import time
from datetime import datetime, timezone
from pathlib import Path

from honeypot import config

from . import features, models, recommend

log = logging.getLogger("analyzer")

NEW_DAYS = int(os.getenv("HP_AI_NEW_DAYS", "3"))
CONTAMINATION = float(os.getenv("HP_AI_CONTAMINATION", "0.06"))

SCHEMA = """
CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT);
CREATE TABLE results (key TEXT PRIMARY KEY, json TEXT);
CREATE TABLE sessions (session_id TEXT PRIMARY KEY, ip TEXT, service TEXT, start TEXT, score INTEGER,
                       anomaly INTEGER, reasons TEXT, campaign TEXT, x REAL, y REAL, n_cmd INTEGER);
"""


def analyze(data_dir=None) -> dict:
    """Analyse UNE source (un dossier) et écrit son ai.db dans ce même dossier : les sources restent isolées."""
    data_dir = Path(data_dir or config.DATA_DIR)
    db_path = data_dir / "honeypot.db"
    t0 = time.time()
    con = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
    try:
        sessions = features.load_sessions(con)
        features.compute(sessions)
        anomalies, _ = models.session_anomalies(sessions, CONTAMINATION)
        camps, by_session, Z = models.campaigns(sessions, NEW_DAYS)
        P = models.projection(Z)
        http_rows = con.execute("SELECT id, ts, src_ip, method, path, query, user_agent, body, techniques "
                                "FROM http_requests ORDER BY id DESC LIMIT 20000").fetchall()
        http = models.http_anomalies(http_rows, new_days=NEW_DAYS)
        novel = models.novel_commands(con, NEW_DAYS)
        rules = models.propose_rules(camps, novel)

        anom_plain = [{"session": a["session"].id, "ip": a["session"].ip, "service": a["session"].service,
                       "start": a["session"].start, "score": a["score"], "anomaly": a["anomaly"],
                       "reasons": a["reasons"], "n_cmd": a["session"].feats["n_cmd"],
                       "campaign": by_session.get(a["session"].id),
                       "first_cmds": a["session"].commands[:3]} for a in anomalies]
        anom_plain.sort(key=lambda a: -a["score"])
        ai = {"anomalies": anom_plain, "campaigns": camps, "http": http, "novel": novel, "rules": rules}
        recs = recommend.build(con, ai, data_dir / "quarantine")
    finally:
        con.close()

    points = []
    if P is not None:
        score_of = {a["session"]: a for a in anom_plain}
        for i, s in enumerate(sessions):
            a = score_of.get(s.id, {})
            points.append({"s": s.id, "x": round(float(P[i, 0]), 4), "y": round(float(P[i, 1]), 4),
                           "c": by_session.get(s.id), "a": bool(a.get("anomaly")), "sc": a.get("score", 0), "ip": s.ip})
    summary = {
        "run_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "duration_s": round(time.time() - t0, 2),
        "sessions": len(sessions), "anomalies": sum(1 for a in anom_plain if a["anomaly"]),
        "campaigns": len(camps), "new_campaigns": sum(1 for c in camps if c["is_new"]),
        "noise": sum(1 for v in by_session.values() if v is None),
        "http_unknown": sum(1 for h in http if h["unclassified"]), "http_flagged": len(http),
        "novel_commands": len(novel), "rules": len(rules), "recommendations": len(recs),
        "critical": sum(1 for r in recs if r["priority"] == 1), "contamination": CONTAMINATION, "new_days": NEW_DAYS,
    }
    _write(data_dir, ai, recs, points, summary, anom_plain)
    log.info("analyse terminée (%s) : %s", data_dir.name, summary)
    return summary


def _write(data_dir, ai, recs, points, summary, anom_plain):
    final = data_dir / "ai.db"
    tmp = data_dir / "ai.db.tmp"
    if tmp.exists():
        tmp.unlink()
    db = sqlite3.connect(tmp)
    db.executescript(SCHEMA)
    db.executemany("INSERT INTO meta VALUES (?,?)", [(k, json.dumps(v)) for k, v in summary.items()])
    for key in ("campaigns", "http", "novel", "rules"):
        db.execute("INSERT INTO results VALUES (?,?)", (key, json.dumps(ai[key], ensure_ascii=False)))
    db.execute("INSERT INTO results VALUES (?,?)", ("recommendations", json.dumps(recs, ensure_ascii=False)))
    db.execute("INSERT INTO results VALUES (?,?)", ("points", json.dumps(points)))
    pos = {p["s"]: p for p in points}
    db.executemany("INSERT INTO sessions VALUES (?,?,?,?,?,?,?,?,?,?,?)", [
        (a["session"], a["ip"], a["service"], a["start"], a["score"], int(a["anomaly"]),
         json.dumps(a["reasons"], ensure_ascii=False), a["campaign"],
         pos.get(a["session"], {}).get("x"), pos.get(a["session"], {}).get("y"), a["n_cmd"]) for a in anom_plain])
    db.commit()
    db.close()
    for attempt in range(10):  # le dashboard peut avoir le fichier ouvert un instant (Windows)
        try:
            os.replace(tmp, final)
            return
        except PermissionError:
            time.sleep(0.5)
    raise RuntimeError("impossible de remplacer ai.db")
