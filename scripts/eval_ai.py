"""Évalue l'IA sur la base de démo : les attaques inédites injectées sont-elles détectées ?

    python scripts/seed_demo.py
    HP_DATA_DIR=./data-demo python -m analyzer --once
    python scripts/eval_ai.py

Rappel (recall)  = part des attaques inédites détectées.
Alertes en trop  = sessions ou requêtes signalées qui ne font pas partie des attaques injectées.
Note : les attaques « historiques » de la démo peuvent aussi être légitimement inhabituelles ;
une alerte en trop n'est donc pas forcément une erreur.
"""
import json
import sqlite3
import sys
from pathlib import Path

DATA = Path(sys.argv[1] if len(sys.argv) > 1 else "data-demo")


def main():
    hp = sqlite3.connect(DATA / "honeypot.db")
    ai = sqlite3.connect(DATA / "ai.db")
    truth_s = {r[0]: r[1] for r in hp.execute("SELECT ref, label FROM demo_truth WHERE kind='session'")}
    truth_h = {int(r[0]): r[1] for r in hp.execute("SELECT ref, label FROM demo_truth WHERE kind='http'")}

    camps = {c["id"]: c for c in json.loads(ai.execute("SELECT json FROM results WHERE key='campaigns'").fetchone()[0])}
    rows = ai.execute("SELECT session_id, anomaly, campaign, score FROM sessions").fetchall()
    flagged = {sid for sid, an, camp, _ in rows if an or (camp and camps.get(camp, {}).get("is_new"))}
    http = {h["id"] for h in json.loads(ai.execute("SELECT json FROM results WHERE key='http'").fetchone()[0])}

    print(f"Sessions analysées : {len(rows)}   signalées : {len(flagged)}")
    by_label = {}
    for sid, label in truth_s.items():
        by_label.setdefault(label, [0, 0])
        by_label[label][1] += 1
        by_label[label][0] += sid in flagged
    for label, (hit, tot) in by_label.items():
        print(f"  {label:<28} détectées {hit}/{tot}")
    tp = len(flagged & set(truth_s))
    print(f"  Rappel sessions : {tp}/{len(truth_s)} = {100 * tp / max(1, len(truth_s)):.0f} %")
    print(f"  Alertes hors injection : {len(flagged - set(truth_s))} sur {len(rows) - len(truth_s)} sessions "
          f"({100 * len(flagged - set(truth_s)) / max(1, len(rows) - len(truth_s)):.1f} %)")

    hit_h = len(http & set(truth_h))
    print(f"\nRequêtes web inédites détectées : {hit_h}/{len(truth_h)} = {100 * hit_h / max(1, len(truth_h)):.0f} %")
    print(f"  Alertes web hors injection : {len(http - set(truth_h))}")


if __name__ == "__main__":
    main()
