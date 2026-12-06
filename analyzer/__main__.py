"""Analyseur IA du honeypot.

    python -m analyzer --once      une analyse puis quitte
    python -m analyzer             boucle (intervalle HP_AI_INTERVAL, défaut 3600 s)

Sources analysées : HP_AI_DATA_DIRS (ex. "/data,/data-vms"), sinon HP_DATA_DIR.
Chaque source est analysée séparément et garde son propre ai.db.
"""
import argparse
import logging
import os
import time
from pathlib import Path

from honeypot import config

from .engine import analyze


def main():
    p = argparse.ArgumentParser(description="Analyseur IA du honeypot")
    p.add_argument("--once", action="store_true", help="une seule analyse")
    args = p.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    interval = int(os.getenv("HP_AI_INTERVAL", "3600"))
    dirs = [Path(d.strip()) for d in os.getenv("HP_AI_DATA_DIRS", "").split(",") if d.strip()] or [config.DATA_DIR]
    while True:
        for d in dirs:
            if (d / "honeypot.db").exists():
                try:
                    analyze(d)
                except Exception:  # une erreur sur une source ne doit pas bloquer les autres
                    logging.exception("analyse échouée pour %s", d)
            else:
                logging.info("pas encore de données dans %s", d)
        if args.once:
            return
        time.sleep(interval)


if __name__ == "__main__":
    main()
