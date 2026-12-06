"""Modèles d'apprentissage non supervisé.

1. Anomalies de session  : Isolation Forest sur les caractéristiques comportementales.
2. Campagnes             : TF-IDF des commandes normalisées + SVD + HDBSCAN.
3. Requêtes web inédites : TF-IDF de n-grammes de caractères + Isolation Forest.
4. Commandes inédites    : commandes jamais vues avant et non reconnues par les règles.

Aucune étiquette n'est nécessaire : les modèles apprennent ce qui est « habituel »
dans les attaques observées et signalent ce qui s'en écarte.
"""
import hashlib
import re
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone

import numpy as np
from sklearn.cluster import HDBSCAN
from sklearn.decomposition import TruncatedSVD
from sklearn.ensemble import IsolationForest
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.manifold import TSNE

from honeypot.mitre import CATALOG

from .features import FEATURES, KEYS, describe

# ------------------------------------------------------------------ normalisation
_NORM = [
    (re.compile(r"(?:https?|ftp|tftp|stratum\+tcp)://\S+", re.I), " URL "),
    (re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?\b"), " IP "),
    (re.compile(r"\b[A-Za-z0-9+/]{24,}={0,2}"), " B64 "),
    (re.compile(r"\\x[0-9a-fA-F]{2}(?:\\x[0-9a-fA-F]{2})+"), " HEX "),
    (re.compile(r"\b[0-9a-f]{16,}\b", re.I), " HASH "),
    (re.compile(r"\b\d+\b"), " N "),
]
STOP = {"cd", "N", "sh", "-c", "&&", ";", "|", "||", ">", ">>", "2>/dev/null", "/tmp", "echo", "-rf", "rm"}
PLACEHOLDERS = {"URL", "IP", "B64", "HEX", "HASH", "N"}


def _label_token(t: str) -> bool:
    """Garde les jetons parlants pour nommer une campagne (au moins un mot de 3 lettres, pas un jeton générique)."""
    words = t.split()
    if all(w in PLACEHOLDERS or w in STOP for w in words):
        return False
    return any(re.search(r"[A-Za-z]{3}", w) and w not in PLACEHOLDERS and w not in STOP and not w.startswith("-")
               for w in words)


def normalize(cmd: str) -> str:
    """Remplace ce qui varie d'une attaque à l'autre (IP, URL, nombres, hashs) par des jetons génériques."""
    for rx, rep in _NORM:
        cmd = rx.sub(rep, cmd)
    return " ".join(cmd.split())


def _now():
    return datetime.now(timezone.utc)


# ------------------------------------------------------------------ 1. anomalies
def session_anomalies(sessions, contamination=0.06, seed=0):
    """Retourne [{session, score 0-100, anomaly bool, reasons[]}] et les coordonnées pour la carte."""
    if len(sessions) < 10:
        return [], None
    X = np.array([[s.feats[k] for k in KEYS] for s in sessions], dtype=float)
    Xl = np.log1p(np.clip(X, 0, None))  # écrase les très grandes valeurs
    iso = IsolationForest(n_estimators=300, contamination=contamination, random_state=seed).fit(Xl)
    raw = -iso.score_samples(Xl)
    flags = iso.predict(Xl) == -1
    # score lisible : rang percentile (0 = le plus banal, 100 = le plus inhabituel)
    ranks = raw.argsort().argsort()
    scores = np.round(100 * ranks / max(1, len(raw) - 1)).astype(int)

    # explication : écart robuste à la médiane pour chaque caractéristique
    med = np.median(Xl, axis=0)
    mad = np.median(np.abs(Xl - med), axis=0) * 1.4826
    spread = np.where(mad > 1e-9, mad, np.std(Xl, axis=0) + 1e-9)
    z = (Xl - med) / spread
    out = []
    for i, s in enumerate(sessions):
        order = np.argsort(-np.abs(z[i]))
        reasons = []
        for j in order[:4]:
            if abs(z[i, j]) < 2.5:
                break
            key = KEYS[j]
            typical = float(np.expm1(med[j]))
            reasons.append({
                "feature": key,
                "text": describe(key, X[i, j]),
                "typical": describe(key, typical),
                "dir": "haut" if z[i, j] > 0 else "bas",
                "z": round(float(z[i, j]), 1),
            })
        out.append({"session": s, "score": int(scores[i]), "raw": float(raw[i]),
                    "anomaly": bool(flags[i]), "reasons": reasons})
    return out, Xl


# ------------------------------------------------------------------ 2. campagnes
def campaigns(sessions, new_days=3, min_cluster=3):
    """Regroupe les sessions qui suivent le même « script ». Un groupe apparu récemment = nouvelle campagne."""
    if len(sessions) < max(10, min_cluster * 2):
        return [], {}, None
    docs = [" ".join(normalize(c) for c in s.commands) for s in sessions]
    vec = TfidfVectorizer(token_pattern=r"[^\s]+", ngram_range=(1, 2), min_df=2, sublinear_tf=True, lowercase=False)
    try:
        M = vec.fit_transform(docs)
    except ValueError:  # vocabulaire vide
        return [], {}, None
    k = max(2, min(40, M.shape[1] - 1))
    Z = TruncatedSVD(n_components=k, random_state=0).fit_transform(M)
    Z /= np.linalg.norm(Z, axis=1, keepdims=True) + 1e-9
    labels = HDBSCAN(min_cluster_size=min_cluster, min_samples=2, copy=True).fit_predict(Z)
    if (labels == -1).all():
        # trafic homogène (ex. démarrage du honeypot) : HDBSCAN refuse par défaut un groupe unique
        labels = HDBSCAN(min_cluster_size=min_cluster, min_samples=2, allow_single_cluster=True,
                         copy=True).fit_predict(Z)

    vocab = np.array(vec.get_feature_names_out())
    limit = (_now() - timedelta(days=new_days)).isoformat()
    groups = defaultdict(list)
    for i, lab in enumerate(labels):
        groups[int(lab)].append(i)

    out, by_session = [], {}
    for lab, idx in groups.items():
        if lab == -1:
            for i in idx:
                by_session[sessions[i].id] = None
            continue
        centroid = np.asarray(M[idx].mean(axis=0)).ravel()
        top = []
        for t in vocab[centroid.argsort()[::-1]]:
            if centroid[vec.vocabulary_[t]] <= 0:
                break
            if _label_token(t) and not any(t in u or u in t for u in top):
                top.append(t)
            if len(top) == 6:
                break
        members = [sessions[i] for i in idx]
        techs = Counter(t for s in members for csv in s.techs for t in csv.split(",") if t)
        first = min(s.start for s in members)
        cid = hashlib.sha1(" ".join(sorted(top[:4])).encode()).hexdigest()[:8]
        # session la plus proche du centre = exemple représentatif
        center = Z[idx].mean(axis=0)
        rep = members[int(np.argmin(((Z[idx] - center) ** 2).sum(axis=1)))]
        services = Counter(s.service for s in members)
        unknown = sum(1 for s in members for t in s.techs if not t) / max(1, sum(len(s.techs) for s in members))
        out.append({
            "id": cid, "label": " · ".join(top[:3]) or "commandes génériques",
            "tokens": top, "size": len(members), "ips": len({s.ip for s in members}),
            "first_seen": first, "last_seen": max(s.start for s in members),
            "is_new": first >= limit,
            "techniques": [t for t, _ in techs.most_common(6)],
            "services": [s for s, _ in services.most_common()],
            "unknown_ratio": round(unknown, 3),
            "example": rep.id, "example_cmds": rep.commands[:12],
        })
        for s in members:
            by_session[s.id] = cid
    out.sort(key=lambda c: (not c["is_new"], -c["size"]))
    return out, by_session, Z


def projection(Z):
    """Coordonnées 2D pour la carte des sessions, normalisées en [0, 1].
    t-SNE place côte à côte les sessions qui se ressemblent : les campagnes forment des amas lisibles."""
    if Z is None or len(Z) < 5:
        return None
    perplexity = float(min(30, max(5, (len(Z) - 1) // 4)))
    P = TSNE(n_components=2, perplexity=perplexity, init="pca", random_state=0).fit_transform(Z)
    P = P - P.min(axis=0)
    return P / (P.max(axis=0) + 1e-9)


# ------------------------------------------------------------------ 3. web
def http_anomalies(rows, contamination=0.04, limit=60, new_days=3):
    """rows = [(id, ts, ip, method, path, query, ua, body, techniques)]

    Deux signaux combinés :
    - forme inhabituelle de la requête (Isolation Forest sur n-grammes de caractères) ;
    - nouveauté : chemin jamais demandé avant les derniers jours et non reconnu par les règles.
    """
    if len(rows) < 30:
        return []
    limit_ts = (_now() - timedelta(days=new_days)).isoformat()
    first_seen = {}
    for r in rows:
        if r[4] not in first_seen or r[1] < first_seen[r[4]]:
            first_seen[r[4]] = r[1]
    docs = [f"{r[3]} {r[4]}?{r[5]} {(r[7] or '')[:400]}" for r in rows]
    vec = TfidfVectorizer(analyzer="char_wb", ngram_range=(3, 4), max_features=6000, sublinear_tf=True)
    M = vec.fit_transform(docs)
    k = max(2, min(30, M.shape[1] - 1))
    Z = TruncatedSVD(n_components=k, random_state=0).fit_transform(M)
    iso = IsolationForest(n_estimators=200, contamination=contamination, random_state=0).fit(Z)
    raw = -iso.score_samples(Z)
    flags = iso.predict(Z) == -1
    ranks = raw.argsort().argsort()
    path_count = Counter(r[4] for r in rows)
    out = []
    for i, r in enumerate(rows):
        unclassified = not r[8]
        new_path = first_seen[r[4]] >= limit_ts and path_count[r[4]] <= 5
        shape = bool(flags[i]) and (unclassified or path_count[r[4]] <= 2)
        # anormale ou nouvelle, ET non expliquée par les règles = candidate à une attaque inédite
        if shape or (new_path and unclassified):
            out.append({"id": r[0], "ts": r[1], "ip": r[2], "method": r[3], "path": r[4], "query": r[5],
                        "ua": r[6], "body": (r[7] or "")[:400], "techniques": r[8] or "",
                        "score": int(round(100 * ranks[i] / max(1, len(rows) - 1))),
                        "unclassified": unclassified, "path_seen": path_count[r[4]],
                        "signals": [s for s, on in (("forme inhabituelle", shape), ("chemin jamais vu", new_path)) if on]})
    out.sort(key=lambda x: (not x["unclassified"], -x["score"]))
    return out[:limit]


# ------------------------------------------------------------------ 4. commandes inédites
TRIVIAL = {"enable", "system", "shell", "sh", "exit", "logout", "ls", "pwd", "w", "id", "whoami", "uname"}


def novel_commands(con, new_days=3, limit=60):
    limit_ts = (_now() - timedelta(days=new_days)).isoformat()
    rows = con.execute("""SELECT command, MIN(ts) first, COUNT(*) n, COUNT(DISTINCT src_ip) ips, MIN(session_id) sid
                          FROM commands WHERE techniques = '' GROUP BY command
                          HAVING MIN(ts) >= ? ORDER BY ips DESC, n DESC LIMIT ?""", (limit_ts, limit * 2)).fetchall()
    return [{"command": r[0], "first_seen": r[1], "n": r[2], "ips": r[3], "session": r[4]}
            for r in rows if r[0].strip() and r[0].strip() not in TRIVIAL][:limit]


# ------------------------------------------------------------------ règles proposées
def propose_rules(campaign_list, novel_cmds):
    """Propose des expressions régulières pour mitre.py à partir de ce que les règles ratent.
    L'analyste valide avant intégration : l'IA ne modifie jamais les règles seule."""
    rules = []
    for c in campaign_list:
        if c["unknown_ratio"] < 0.3:
            continue
        toks = [t for t in c["tokens"] if len(t) >= 4 and t not in {"URL", "B64", "HEX", "HASH"}
                and not t.startswith("-") and " " not in t][:3]
        if not toks:
            continue
        rx = r"\b(" + "|".join(re.escape(t) for t in toks) + r")\b"
        rules.append({"source": f"campagne {c['id']}", "regex": rx, "examples": c["example_cmds"][:4],
                      "why": f"{round(100 * c['unknown_ratio'])} % des commandes de cette campagne ne sont reconnues par aucune règle"})
    first_words = Counter(n["command"].split()[0] for n in novel_cmds if n["command"].split())
    for word, cnt in first_words.most_common(5):
        if cnt < 2 or len(word) < 3:
            continue
        ex = [n["command"] for n in novel_cmds if n["command"].split()[0] == word][:4]
        rules.append({"source": "commandes inédites", "regex": r"(^|[;&|]\s*)" + re.escape(word) + r"\b",
                      "examples": ex, "why": f"« {word} » apparaît dans {cnt} commandes inédites non classées"})
    return rules


def tech_names(ids):
    return [{"id": t, "name": CATALOG[t].name if t in CATALOG else t} for t in ids]
