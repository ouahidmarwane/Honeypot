"""Test de bout en bout de l'agent Windows, sans VM ni Sysmon.

Démarre un vrai collecteur (HTTP, base temporaire), fait convertir des événements Sysmon/Sécurité
factices par les vraies fonctions de agent/windows/hp_agent.ps1, les envoie, puis vérifie la base.

    python scripts/simulate_win_agent.py
"""
import asyncio
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

from aiohttp import web

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from collector.__main__ import make_app  # noqa: E402
from collector.ingest import VMStore  # noqa: E402

PORT = 18944


def serve(app, ready):
    loop = asyncio.new_event_loop()
    asyncio.set_event_loop(loop)
    runner = web.AppRunner(app)
    loop.run_until_complete(runner.setup())
    loop.run_until_complete(web.TCPSite(runner, "127.0.0.1", PORT).start())
    ready.set()
    loop.run_forever()


def main():
    tmp = Path(tempfile.mkdtemp(prefix="hp-win-"))
    store = VMStore(tmp)
    token = store.add_sensor("vm-win-sim", "windows")
    (tmp / "token").write_text(token)
    ready = threading.Event()
    threading.Thread(target=serve, args=(make_app(store), ready), daemon=True).start()
    ready.wait(5)

    out = subprocess.run(["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File",
                          str(ROOT / "scripts" / "win_agent_harness.ps1"),
                          "-TargetUrl", f"http://127.0.0.1:{PORT}", "-TargetSensor", "vm-win-sim",
                          "-TargetTokenFile", str(tmp / "token")], capture_output=True, text=True, timeout=120)
    print(out.stdout.strip(), out.stderr.strip(), sep="\n")
    time.sleep(0.5)
    c = store.db
    sessions = c.execute("SELECT src_ip, username, client_version FROM sessions").fetchall()
    auth = c.execute("SELECT username, method, success FROM auth ORDER BY id").fetchall()
    cmds = [r[0] for r in c.execute("SELECT command FROM commands ORDER BY id")]
    techs = sorted({r[0] for r in c.execute("SELECT technique_id FROM techniques")})
    evs = c.execute("SELECT type, session_id IS NOT NULL FROM vm_events ORDER BY id").fetchall()
    print("sessions :", sessions)
    print("auth     :", auth)
    print("commandes:", cmds)
    print("vm_events:", evs)
    print("techniques:", techs)
    ok = (out.returncode == 0 and sessions == [("203.0.113.9", "DESKTOP\\user", "sysmon · vm-win-sim")]
          and len(auth) == 3 and len(cmds) == 2 and len(evs) == 5 and all(linked for _, linked in evs)
          and {"T1068", "T1496", "T1547.001", "T1059.001", "T1105"} <= set(techs))
    print("RÉSULTAT :", "OK" if ok else "ÉCHEC")
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
