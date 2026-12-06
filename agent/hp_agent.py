#!/usr/bin/env python3
"""Agent de la VM leurre Linux : lit auditd et envoie les événements au collecteur.

Uniquement la bibliothèque standard Python 3 (rien à installer dans la VM).

    sudo python3 hp_agent.py --collector https://10.10.0.1:8443 --sensor vm-linux-01 --token-file /etc/hp-agent/token

Événements produits :
  login  (USER_LOGIN / USER_AUTH)          connexions réussies et échouées, avec la session auditd
  exec   (execve, clé hp_exec)             chaque programme lancé avec ses arguments complets
  net    (connect, clé hp_net)             connexions sortantes (C2, téléchargement, minage)
  file   (surveillances, clés hp_file/...) écriture dans les fichiers de persistance
"""
import argparse
import json
import os
import re
import socket
import ssl
import struct
import sys
import time
import urllib.error
import urllib.request

try:
    import pwd
except ImportError:  # hors Linux (tests, simulation)
    pwd = None

FIELD = re.compile(r"""([\w\[\]]+)=("[^"]*"|'[^']*'|\S+)""")
HEAD = re.compile(r"^type=(\w+) msg=audit\((\d+\.\d+):(\d+)\):\s?(.*)$")
ARG = re.compile(r"^a(\d+)(?:\[(\d+)\])?$")
UNSET = "4294967295"
SINGLE = {"USER_LOGIN", "USER_AUTH", "USER_ERR"}


# ------------------------------------------------------------------ parsing
def _unq(v: str) -> str:
    if len(v) >= 2 and v[0] == v[-1] and v[0] in "\"'":
        return v[1:-1]
    return v


def _hexstr(v: str) -> str:
    """auditd encode en hexadécimal les arguments contenant espaces ou caractères spéciaux."""
    if len(v) >= 2 and v[0] == '"':
        return v[1:-1]
    if re.fullmatch(r"[0-9A-Fa-f]+", v) and len(v) % 2 == 0:
        try:
            return bytes.fromhex(v).decode("utf-8", "replace").replace("\x00", " ").strip()
        except ValueError:
            pass
    return v


def fields(body: str) -> dict:
    body = body.split("\x1d", 1)[0]  # format ENRICHED : on ignore la partie traduite
    return {k: v for k, v in FIELD.findall(body)}


def parse_line(line: str):
    m = HEAD.match(line.strip())
    if not m:
        return None
    rtype, ts, serial, body = m.groups()
    return {"type": rtype, "ts": float(ts), "serial": serial, "f": fields(body)}


def _sockaddr(hexv: str):
    try:
        raw = bytes.fromhex(hexv)
    except ValueError:
        return None
    if len(raw) < 8:
        return None
    family = struct.unpack("<H", raw[:2])[0]
    if family == 2:  # AF_INET
        return socket.inet_ntop(socket.AF_INET, raw[4:8]), struct.unpack(">H", raw[2:4])[0]
    if family == 10 and len(raw) >= 24:  # AF_INET6
        return socket.inet_ntop(socket.AF_INET6, raw[8:24]), struct.unpack(">H", raw[2:4])[0]
    return None  # AF_UNIX et autres : ignorés


def _user(uid: str) -> str:
    try:
        return pwd.getpwuid(int(uid)).pw_name if pwd else uid
    except (KeyError, ValueError):
        return uid


def build(records: list):
    """Transforme un groupe d'enregistrements auditd (même numéro de série) en événement."""
    by = {}
    for r in records:
        by.setdefault(r["type"], []).append(r["f"])
    ts = records[0]["ts"]

    for t in SINGLE:
        if t in by:
            f = by[t][0]
            msg = fields(_unq(f.get("msg", "")))
            op = _unq(msg.get("op", ""))
            if t == "USER_LOGIN" or op.startswith("PAM:authentication"):
                ok = _unq(msg.get("res", "")) == "success"
                if t == "USER_AUTH" and ok:
                    return None  # la réussite est reprise par USER_LOGIN (qui porte la session)
                user = _unq(msg.get("acct", "")) or (_user(msg["id"]) if "id" in msg else "?")
                ip = _unq(msg.get("addr", "")) or _unq(msg.get("hostname", ""))
                return {"type": "login", "ts": ts, "user": user, "ip": ip if ip not in ("?", "") else None,
                        "ok": ok, "ses": f.get("ses") if f.get("ses") != UNSET else None,
                        "method": "ssh" if "sshd" in _unq(msg.get("exe", "")) else _unq(msg.get("terminal", "")) or "login"}
            return None

    sc = (by.get("SYSCALL") or [{}])[0]
    key = _unq(sc.get("key", ""))
    base = {"ts": ts, "ses": sc.get("ses") if sc.get("ses") != UNSET else None,
            "pid": int(sc.get("pid", 0) or 0), "ppid": int(sc.get("ppid", 0) or 0),
            "uid": int(sc.get("uid", -1)) if sc.get("uid", "").isdigit() else None,
            "auid": int(sc.get("auid")) if sc.get("auid", "").isdigit() else None,
            "exe": _unq(sc.get("exe", ""))}

    if "EXECVE" in by:
        parts = {}
        for f in by["EXECVE"]:
            for k, v in f.items():
                m = ARG.match(k)
                if m:
                    parts.setdefault(int(m.group(1)), []).append((int(m.group(2) or 0), _hexstr(v)))
        argv = ["".join(s for _, s in sorted(parts[i])) for i in sorted(parts)]
        cwd = _unq((by.get("CWD") or [{}])[0].get("cwd", ""))
        return {"type": "exec", **base, "argv": argv, "cwd": cwd}

    if "SOCKADDR" in by and (key == "hp_net" or sc.get("syscall") in ("42", "connect")):
        addr = _sockaddr(by["SOCKADDR"][0].get("saddr", ""))
        if not addr:
            return None
        return {"type": "net", **base, "dst_ip": addr[0], "dst_port": addr[1]}

    if key.startswith("hp_file") or key == "hp_drop":
        paths = [p for p in by.get("PATH", []) if p.get("nametype") not in ("PARENT",)]
        if not paths:
            return None
        nt = paths[0].get("nametype", "")
        op = {"CREATE": "création", "DELETE": "suppression"}.get(nt, "écriture")
        name = _unq(paths[0].get("name", ""))
        if name and not name.startswith("/"):
            cwd = _unq((by.get("CWD") or [{}])[0].get("cwd", ""))
            name = f"{cwd.rstrip('/')}/{name}" if cwd else name
        return {"type": "file", **base, "path": name, "op": op}
    return None


class Grouper:
    """Regroupe les lignes auditd par numéro de série ; émet à l'enregistrement EOE (ou après 3 s)."""

    def __init__(self):
        self.pending = {}

    def feed(self, line: str):
        r = parse_line(line)
        out = []
        if not r:
            return out
        if r["type"] in SINGLE:
            ev = build([r])
            return [ev] if ev else []
        if r["type"] == "EOE":
            recs = self.pending.pop(r["serial"], None)
            if recs:
                ev = build(recs)
                if ev:
                    out.append(ev)
            return out
        self.pending.setdefault(r["serial"], []).append(r)
        return out

    def flush_stale(self, older_than=3.0):
        now, out = time.time(), []
        for serial in [s for s, recs in self.pending.items() if now - recs[0]["ts"] > older_than]:
            ev = build(self.pending.pop(serial))
            if ev:
                out.append(ev)
        return out


# ------------------------------------------------------------------ envoi
class Sender:
    def __init__(self, url, sensor, token, cafile=None, insecure=False):
        self.url = url.rstrip("/") + "/v1/events"
        self.sensor, self.token = sensor, token
        self.ctx = None
        if url.startswith("https"):
            self.ctx = ssl.create_default_context(cafile=cafile)
            if insecure:
                self.ctx.check_hostname = False
                self.ctx.verify_mode = ssl.CERT_NONE
        self.queue = []

    def send(self, events) -> bool:
        self.queue.extend(events)
        self.queue = self.queue[-20000:]  # tampon borné si le collecteur est injoignable
        while self.queue:
            batch = self.queue[:500]
            req = urllib.request.Request(self.url, data=json.dumps({"events": batch}).encode(), method="POST", headers={
                "Content-Type": "application/json", "Authorization": f"Bearer {self.token}", "X-Sensor": self.sensor})
            try:
                with urllib.request.urlopen(req, timeout=10, context=self.ctx) as r:
                    if r.status != 200:
                        return False
            except (urllib.error.URLError, OSError) as e:
                print(f"[hp-agent] collecteur injoignable ({e}), {len(self.queue)} événements en attente", file=sys.stderr)
                return False
            del self.queue[:len(batch)]
        return True


def _tail(path, from_start):
    """Suit un fichier comme tail -F (gère la rotation d'audit.log)."""
    f = open(path, "r", errors="replace")
    if not from_start:
        f.seek(0, os.SEEK_END)
    ino = os.fstat(f.fileno()).st_ino
    while True:
        line = f.readline()
        if line:
            yield line
            continue
        yield None
        try:
            st = os.stat(path)
            if st.st_ino != ino or st.st_size < f.tell():
                f.close()
                f = open(path, "r", errors="replace")
                ino = os.fstat(f.fileno()).st_ino
        except FileNotFoundError:
            pass


def main():
    p = argparse.ArgumentParser(description="Agent auditd de la VM leurre")
    p.add_argument("--collector", required=True)
    p.add_argument("--sensor", required=True)
    p.add_argument("--token-file", required=True)
    p.add_argument("--audit-log", default="/var/log/audit/audit.log")
    p.add_argument("--interval", type=float, default=3.0, help="secondes entre deux envois")
    p.add_argument("--cafile", help="certificat du collecteur (autosigné)")
    p.add_argument("--insecure", action="store_true", help="ne pas vérifier le certificat (labo uniquement)")
    p.add_argument("--from-start", action="store_true", help="relire le journal depuis le début")
    p.add_argument("--once", action="store_true", help="lire le fichier jusqu'au bout, envoyer, quitter")
    a = p.parse_args()

    token = open(a.token_file).read().strip()
    sender = Sender(a.collector, a.sensor, token, a.cafile, a.insecure)
    collector_port = int(re.search(r":(\d+)", a.collector.split("//", 1)[-1]).group(1)) if re.search(r":(\d+)", a.collector.split("//", 1)[-1]) else 443
    me = os.getpid()
    grouper, buf, last = Grouper(), [], time.time()

    def keep(ev):
        # l'agent ne doit pas se surveiller lui-même (sa connexion au collecteur créerait une boucle)
        return not (ev.get("pid") == me or (ev["type"] == "net" and ev.get("dst_port") == collector_port and ev.get("pid") == me))

    for line in _tail(a.audit_log, a.from_start or a.once):
        if line is None:
            buf += [e for e in grouper.flush_stale(0 if a.once else 3.0) if keep(e)]
            if a.once:
                sender.send(buf)
                return
            time.sleep(0.2)
        else:
            buf += [e for e in grouper.feed(line) if keep(e)]
        if buf and (time.time() - last >= a.interval or len(buf) >= 500):
            sender.send(buf)
            buf, last = [], time.time()


if __name__ == "__main__":
    main()
