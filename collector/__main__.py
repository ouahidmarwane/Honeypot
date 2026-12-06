"""Collecteur des VMs leurres.

    python -m collector add-sensor vm-linux-01 --os linux   affiche le jeton (une seule fois)
    python -m collector list                                 capteurs déclarés
    python -m collector serve                                reçoit les événements (port 8443)

Les données vont UNIQUEMENT dans HP_VM_DATA_DIR (défaut ./data-vms), jamais dans la base du honeypot ni de la démo.
TLS : définir HP_COLLECTOR_CERT et HP_COLLECTOR_KEY (sinon HTTP, à réserver à un réseau de labo isolé).
"""
import argparse
import logging
import os
import ssl
from pathlib import Path

from aiohttp import web

from .ingest import VMStore

DATA = Path(os.getenv("HP_VM_DATA_DIR", "./data-vms")).resolve()
MAX_BODY = 5 * 1024 * 1024
log = logging.getLogger("collector")


def make_app(store: VMStore) -> web.Application:
    async def events(request: web.Request):
        sensor = request.headers.get("X-Sensor", "")
        auth = request.headers.get("Authorization", "")
        token = auth[7:] if auth.startswith("Bearer ") else ""
        if not store.check_token(sensor, token):
            log.warning("jeton refusé pour %r depuis %s", sensor, request.remote)
            return web.json_response({"error": "unauthorized"}, status=401)
        try:
            body = await request.json()
        except ValueError:
            return web.json_response({"error": "json invalide"}, status=400)
        evs = body.get("events") if isinstance(body, dict) else None
        if not isinstance(evs, list):
            return web.json_response({"error": "champ events manquant"}, status=400)
        n = store.ingest(sensor, evs, request.remote or "?")
        return web.json_response({"accepted": n})

    async def health(_request):
        return web.json_response({"ok": True})

    app = web.Application(client_max_size=MAX_BODY)
    app.router.add_post("/v1/events", events)
    app.router.add_get("/v1/health", health)
    return app


def main():
    p = argparse.ArgumentParser(prog="python -m collector")
    sub = p.add_subparsers(dest="cmd", required=True)
    a = sub.add_parser("add-sensor", help="déclarer une VM et générer son jeton")
    a.add_argument("name")
    a.add_argument("--os", default="linux", choices=["linux", "windows"])
    sub.add_parser("list", help="lister les capteurs")
    s = sub.add_parser("serve", help="démarrer le collecteur")
    s.add_argument("--host", default=os.getenv("HP_COLLECTOR_HOST", "0.0.0.0"))
    s.add_argument("--port", type=int, default=int(os.getenv("HP_COLLECTOR_PORT", "8443")))
    args = p.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    store = VMStore(DATA)

    if args.cmd == "add-sensor":
        token = store.add_sensor(args.name, args.os)
        print(f"Capteur « {args.name} » déclaré dans {DATA}")
        print(f"Jeton (affiché une seule fois, à copier dans la VM) :\n{token}")
    elif args.cmd == "list":
        for name, os_name, created, last, ip, n in store.sensors():
            print(f"{name:<20} {os_name:<8} événements={n:<8} dernier contact={last or 'jamais'} ({ip or '-'})")
    else:
        ctx = None
        cert, key = os.getenv("HP_COLLECTOR_CERT"), os.getenv("HP_COLLECTOR_KEY")
        if cert and key:
            ctx = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
            ctx.load_cert_chain(cert, key)
        else:
            log.warning("TLS désactivé : à utiliser seulement sur un réseau de labo isolé")
        log.info("collecteur en écoute sur %s:%d → %s", args.host, args.port, DATA)
        web.run_app(make_app(store), host=args.host, port=args.port, ssl_context=ctx, access_log=None, print=None)


if __name__ == "__main__":
    main()
