"""Extraction de caractéristiques comportementales à partir de la base du honeypot.

Chaque session (intrusion avec commandes) devient un vecteur de chiffres décrivant
COMMENT l'attaquant se comporte, indépendamment des signatures connues.
"""
import math
import re
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime

from honeypot.mitre import CATALOG

DOWNLOAD_RX = re.compile(r"\b(wget|curl|tftp|ftpget|scp)\b|/dev/tcp/", re.I)

# (clé, libellé lisible, unité) — l'ordre définit les colonnes de la matrice
FEATURES = [
    ("n_cmd", "commandes", ""),
    ("n_unique", "commandes distinctes", ""),
    ("unknown_ratio", "part de commandes non reconnues par les règles", "%"),
    ("rare_ratio", "part de commandes jamais vues ailleurs", "%"),
    ("n_download", "téléchargements", ""),
    ("n_tech", "techniques ATT&CK", ""),
    ("n_tactics", "tactiques ATT&CK", ""),
    ("duration", "durée", "s"),
    ("gap_mean", "délai moyen entre commandes", "s"),
    ("gap_cv", "irrégularité du rythme de frappe", ""),
    ("cmd_len", "longueur moyenne des commandes", "car."),
    ("n_pipes", "enchaînements (| ; &&)", ""),
    ("entropy", "entropie des caractères (obfuscation)", "bits"),
    ("auth_attempts", "tentatives avant d'entrer", ""),
]
KEYS = [k for k, _, _ in FEATURES]


@dataclass
class Session:
    id: str
    service: str
    ip: str
    start: str
    client: str | None
    commands: list[str] = field(default_factory=list)
    techs: list[str] = field(default_factory=list)  # chaîne CSV par commande
    ts: list[str] = field(default_factory=list)
    auth_attempts: int = 0
    feats: dict = field(default_factory=dict)


def _entropy(text: str) -> float:
    if not text:
        return 0.0
    c = Counter(text)
    n = len(text)
    return -sum(v / n * math.log2(v / n) for v in c.values())


def load_sessions(con, since: str | None = None) -> list[Session]:
    """Sessions authentifiées ayant au moins une commande."""
    args = (since,) if since else ()
    w = "AND s.start_ts >= ?" if since else ""
    sessions = {}
    for r in con.execute(f"""SELECT s.id, s.service, s.src_ip, s.start_ts, s.client_version,
                                    (SELECT COUNT(*) FROM auth a WHERE a.session_id = s.id) na
                             FROM sessions s WHERE s.authenticated = 1 {w}""", args):
        sessions[r[0]] = Session(r[0], r[1], r[2], r[3], r[4], auth_attempts=r[5])
    for sid, cmd, tech, ts in con.execute("SELECT session_id, command, techniques, ts FROM commands ORDER BY id"):
        s = sessions.get(sid)
        if s:
            s.commands.append(cmd)
            s.techs.append(tech or "")
            s.ts.append(ts)
    return [s for s in sessions.values() if s.commands]


def compute(sessions: list[Session]) -> None:
    """Remplit s.feats pour chaque session."""
    # fréquence globale de chaque commande (en nombre de sessions) pour mesurer la rareté
    seen_in = Counter()
    for s in sessions:
        seen_in.update(set(s.commands))
    for s in sessions:
        n = len(s.commands)
        times = [datetime.fromisoformat(t) for t in s.ts]
        gaps = [(b - a).total_seconds() for a, b in zip(times, times[1:])] or [0.0]
        gm = sum(gaps) / len(gaps)
        gsd = math.sqrt(sum((g - gm) ** 2 for g in gaps) / len(gaps))
        tech_ids = {t for csv in s.techs for t in csv.split(",") if t}
        tactics = {CATALOG[t].tactic for t in tech_ids if t in CATALOG}
        joined = "\n".join(s.commands)
        s.feats = {
            "n_cmd": n,
            "n_unique": len(set(s.commands)),
            "unknown_ratio": sum(1 for t in s.techs if not t) / n,
            "rare_ratio": sum(1 for c in set(s.commands) if seen_in[c] == 1) / max(1, len(set(s.commands))),
            "n_download": sum(1 for c in s.commands if DOWNLOAD_RX.search(c)),
            "n_tech": len(tech_ids),
            "n_tactics": len(tactics),
            "duration": (times[-1] - times[0]).total_seconds() if len(times) > 1 else 0.0,
            "gap_mean": gm,
            "gap_cv": gsd / gm if gm > 0 else 0.0,
            "cmd_len": sum(len(c) for c in s.commands) / n,
            "n_pipes": sum(c.count("|") + c.count(";") + c.count("&&") for c in s.commands),
            "entropy": _entropy(joined),
            "auth_attempts": s.auth_attempts,
        }


def describe(key: str, value: float) -> str:
    label, unit = next((l, u) for k, l, u in FEATURES if k == key)
    if unit == "%":
        return f"{round(100 * value)} % {label}"
    if unit == "s":
        return f"{label} : {value:.0f} s" if value < 120 else f"{label} : {value / 60:.0f} min"
    if unit in ("car.", "bits"):
        return f"{label} : {value:.1f} {unit}"
    if key == "gap_cv":
        return f"{label} : {value:.2f}"
    return f"{int(round(value))} {label}"
