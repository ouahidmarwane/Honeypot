"""Point d'entrée : python -m honeypot.main"""
import asyncio
import logging
import signal

from . import config
from .services import ftp, http, ssh, telnet
from .storage import Store

SERVICES = {"ssh": ssh.start, "telnet": telnet.start, "http": http.start, "ftp": ftp.start}


async def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    config.ensure_dirs()
    store = Store()
    for name in config.ENABLED_SERVICES:
        if name not in SERVICES:
            raise SystemExit(f"Service inconnu: {name}")
        await SERVICES[name](store)
    logging.info("Honeypot démarré : %s — données dans %s", ", ".join(config.ENABLED_SERVICES), config.DATA_DIR)

    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, stop.set)
        except NotImplementedError:  # Windows
            pass
    await stop.wait()
    store.close()


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        pass
