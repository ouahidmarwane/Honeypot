"""Traduction des événements des VMs leurres vers le modèle de données de la plateforme.

Les événements arrivent déjà structurés par l'agent :
  login : {"type":"login","ts","user","ip","ok","method"}
  exec  : {"type":"exec","ts","ses","auid","uid","pid","ppid","exe","argv":[...],"cwd"}
  net   : {"type":"net","ts","ses","pid","exe","dst_ip","dst_port"}
  file  : {"type":"file","ts","ses","pid","exe","path","op"}
  reg   : {"type":"reg","ts","ses","pid","exe","path","value"}          (Windows uniquement)

VM Windows (Sysmon) : « ses » est le LogonId Windows ; chaque processus porte aussi son
ProcessGuid (« guid ») et celui de son parent (« pguid »). Un processus lancé en SYSTEM
change de LogonId : c'est la filiation des GUID qui le rattache à la session de l'attaquant.

Ils sont écrits dans la base de la source « vms » (dossier séparé) :
  - tables communes (sessions, auth, commands, techniques) → règles ATT&CK, IA et recommandations fonctionnent sans changement ;
  - table vm_events → activité brute (processus, réseau, fichiers) pour l'analyse fine.
"""
import hashlib
import hmac
import json
import secrets
import sqlite3
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path

from honeypot.mitre import BRUTE_FORCE, VALID_ACCOUNTS, Technique, classify_command, classify_windows, ids
from honeypot.storage import SCHEMA

VM_SCHEMA = """
CREATE TABLE IF NOT EXISTS sensors (
    name TEXT PRIMARY KEY, os TEXT, token_hash TEXT, created TEXT, last_seen TEXT, last_ip TEXT, events INTEGER DEFAULT 0
);
CREATE TABLE IF NOT EXISTS vm_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT, sensor TEXT, session_id TEXT, type TEXT,
    pid INTEGER, ppid INTEGER, uid INTEGER, exe TEXT, detail TEXT, dst_ip TEXT, dst_port INTEGER, path TEXT, raw TEXT
);
CREATE TABLE IF NOT EXISTS vm_sessions (sensor TEXT, ses TEXT, session_id TEXT, last_ts TEXT, PRIMARY KEY (sensor, ses));
CREATE TABLE IF NOT EXISTS vm_procs (sensor TEXT, guid TEXT, session_id TEXT, user TEXT, PRIMARY KEY (sensor, guid));
CREATE INDEX IF NOT EXISTS idx_vm_ev_session ON vm_events(session_id);
CREATE INDEX IF NOT EXISTS idx_vm_ev_sensor ON vm_events(sensor, ts);
"""

UNSET_SES = {"4294967295", "-1", "", None, "0x0", "0x3e7", "0x3e4", "0x3e5"}  # auditd non défini ; Windows SYSTEM / services
SESSION_GAP = timedelta(hours=6)  # au-delà, un même numéro de session auditd = nouvelle session
MINING_PORTS = {3333, 4444, 5555, 7777, 14444, 45700}

PERSIST_PATHS = [
    ("/.ssh/authorized_keys", Technique("T1098.004", "SSH Authorized Keys", "Persistence")),
    ("/etc/cron", Technique("T1053.003", "Cron", "Persistence")),
    ("/var/spool/cron", Technique("T1053.003", "Cron", "Persistence")),
    ("/etc/systemd/system", Technique("T1543.002", "Systemd Service", "Persistence")),
    ("/etc/rc.local", Technique("T1037.004", "RC Scripts", "Persistence")),
    ("/etc/passwd", Technique("T1136.001", "Create Account: Local Account", "Persistence")),
    ("/etc/shadow", Technique("T1098", "Account Manipulation", "Persistence")),
    ("/etc/sudoers", Technique("T1548.003", "Sudo and Sudo Caching", "Privilege Escalation")),
    ("/etc/ld.so.preload", Technique("T1574.006", "Dynamic Linker Hijacking", "Persistence")),
]
T_C2 = Technique("T1071", "Application Layer Protocol (connexion sortante)", "Command and Control")
T_MINING = Technique("T1496", "Resource Hijacking", "Impact")
T_ROOT = Technique("T1068", "Exploitation for Privilege Escalation (uid 0 depuis un compte non root)", "Privilege Escalation")
T_SYSTEM = Technique("T1068", "Exploitation for Privilege Escalation (SYSTEM depuis un compte utilisateur)", "Privilege Escalation")

# Windows : chemins comparés en minuscules
WIN_PERSIST_FILES = [
    ("\\start menu\\programs\\startup\\", Technique("T1547.001", "Registry Run Keys / Startup Folder", "Persistence")),
    ("\\windows\\system32\\tasks\\", Technique("T1053.005", "Scheduled Task", "Persistence")),
    ("\\windows\\system32\\drivers\\etc\\hosts", Technique("T1565.001", "Stored Data Manipulation (hosts)", "Impact")),
]
WIN_PERSIST_REG = [
    ("\\currentversion\\run", Technique("T1547.001", "Registry Run Keys / Startup Folder", "Persistence")),
    ("\\currentcontrolset\\services\\", Technique("T1543.003", "Windows Service", "Persistence")),
    ("\\winlogon\\", Technique("T1547.004", "Winlogon Helper DLL", "Persistence")),
    ("\\image file execution options\\", Technique("T1546.012", "Image File Execution Options Injection", "Persistence")),
    ("\\windows defender\\", Technique("T1562.001", "Disable or Modify Tools", "Defense Evasion")),
]
SYSTEM_USERS = {"nt authority\\system", "autorite nt\\systeme", "autorité nt\\système", "system"}


def _hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def _norm_ts(ts) -> str:
    """Accepte un timestamp epoch (auditd) ou ISO, renvoie de l'ISO UTC à la seconde."""
    if isinstance(ts, (int, float)):
        return datetime.fromtimestamp(float(ts), timezone.utc).isoformat(timespec="seconds")
    try:
        d = datetime.fromisoformat(str(ts))
        if d.tzinfo is None:
            d = d.replace(tzinfo=timezone.utc)
        return d.astimezone(timezone.utc).isoformat(timespec="seconds")
    except ValueError:
        return datetime.now(timezone.utc).isoformat(timespec="seconds")


class VMStore:
    def __init__(self, data_dir: Path):
        self.dir = Path(data_dir)
        self.dir.mkdir(parents=True, exist_ok=True)
        self.db = sqlite3.connect(self.dir / "honeypot.db", check_same_thread=False, isolation_level=None)
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.executescript(SCHEMA)
        self.db.executescript(VM_SCHEMA)
        cols = {r[1] for r in self.db.execute("PRAGMA table_info(sensors)")}
        for col in ("vm_name", "vm_ip", "snapshot", "notes"):  # migration des bases existantes
            if col not in cols:
                self.db.execute(f"ALTER TABLE sensors ADD COLUMN {col} TEXT")
        self.lock = threading.Lock()
        self._os = {}

    def close(self):
        self.db.close()

    # ------------------------------------------------------------ capteurs
    def add_sensor(self, name: str, os_name: str, vm_name: str = None, vm_ip: str = None,
                   snapshot: str = None, notes: str = None) -> str:
        """Crée (ou recrée) un capteur et retourne son jeton. Seul le hash du jeton est conservé."""
        token = secrets.token_urlsafe(32)
        self._os.pop(name, None)
        with self.lock:
            self.db.execute(
                "INSERT INTO sensors (name, os, token_hash, created, events, vm_name, vm_ip, snapshot, notes) "
                "VALUES (?,?,?,?,0,?,?,?,?) ON CONFLICT(name) DO UPDATE SET os=excluded.os, token_hash=excluded.token_hash, "
                "vm_name=COALESCE(excluded.vm_name, vm_name), vm_ip=COALESCE(excluded.vm_ip, vm_ip), "
                "snapshot=COALESCE(excluded.snapshot, snapshot), notes=COALESCE(excluded.notes, notes)",
                (name, os_name, _hash(token), _norm_ts(datetime.now(timezone.utc).isoformat()),
                 vm_name, vm_ip, snapshot, notes))
        return token

    def exists(self, name: str) -> bool:
        return bool(self.db.execute("SELECT 1 FROM sensors WHERE name=?", (name,)).fetchone())

    def revoke(self, name: str) -> None:
        """Retire le jeton : la VM ne peut plus envoyer d'événements. L'historique est conservé."""
        with self.lock:
            self.db.execute("UPDATE sensors SET token_hash=NULL WHERE name=?", (name,))

    def check_token(self, name: str, token: str) -> bool:
        row = self.db.execute("SELECT token_hash FROM sensors WHERE name=?", (name,)).fetchone()
        return bool(row and row[0]) and hmac.compare_digest(row[0], _hash(token or ""))

    def sensors(self):
        return self.db.execute("SELECT name, os, created, last_seen, last_ip, events FROM sensors ORDER BY name").fetchall()

    def os_of(self, sensor: str) -> str:
        if sensor not in self._os:
            r = self.db.execute("SELECT os FROM sensors WHERE name=?", (sensor,)).fetchone()
            self._os[sensor] = (r[0] if r else None) or "linux"
        return self._os[sensor]

    # ------------------------------------------------------------ sessions
    def _session(self, sensor: str, ses, ts: str, user=None, ip=None, create=True):
        """Associe un numéro de session auditd à une session de la plateforme."""
        if ses in UNSET_SES:
            return None
        ses = str(ses)
        row = self.db.execute("SELECT session_id, last_ts FROM vm_sessions WHERE sensor=? AND ses=?", (sensor, ses)).fetchone()
        if row and datetime.fromisoformat(ts) - datetime.fromisoformat(row[1]) < SESSION_GAP:
            self.db.execute("UPDATE vm_sessions SET last_ts=? WHERE sensor=? AND ses=?", (max(ts, row[1]), sensor, ses))
            self.db.execute("UPDATE sessions SET end_ts=? WHERE id=? AND (end_ts IS NULL OR end_ts < ?)", (ts, row[0], ts))
            return row[0]
        if not create:
            return None
        sid = hashlib.sha1(f"{sensor}:{ses}:{ts}".encode()).hexdigest()[:16]
        self.db.execute("INSERT OR REPLACE INTO vm_sessions VALUES (?,?,?,?)", (sensor, ses, sid, ts))
        self.db.execute("INSERT OR IGNORE INTO sessions (id, service, src_ip, src_port, start_ts, end_ts, username, client_version, authenticated) "
                        "VALUES (?,?,?,?,?,?,?,?,1)", (sid, f"vm:{sensor}", ip or "local", 0, ts, ts, user,
                                                       f"{'sysmon' if self.os_of(sensor) == 'windows' else 'auditd'} · {sensor}"))
        return sid

    def _tech(self, ts, sid, ip, sensor, techs, evidence):
        for t in techs:
            self.db.execute("INSERT INTO techniques (ts, session_id, src_ip, service, technique_id, evidence) VALUES (?,?,?,?,?,?)",
                            (ts, sid, ip, f"vm:{sensor}", t.id, evidence[:500]))

    def _proc_session(self, sensor, ev, ts):
        """Windows : session par LogonId, sinon héritée du processus (ou de son parent) par ProcessGuid."""
        sid = self._session(sensor, ev.get("ses"), ts, create=False)
        for key in ("guid", "pguid"):
            if sid or not ev.get(key):
                continue
            r = self.db.execute("SELECT session_id FROM vm_procs WHERE sensor=? AND guid=?", (sensor, ev[key])).fetchone()
            sid = r[0] if r else None
        return sid

    def _session_user(self, sid):
        r = self.db.execute("SELECT username FROM sessions WHERE id=?", (sid,)).fetchone()
        return (r[0] or "") if r else ""

    def _ip_of(self, sid):
        if not sid:
            return "local"
        r = self.db.execute("SELECT src_ip FROM sessions WHERE id=?", (sid,)).fetchone()
        return r[0] if r else "local"

    # ------------------------------------------------------------ ingestion
    def ingest(self, sensor: str, events: list, peer: str) -> int:
        n = 0
        with self.lock:
            self.db.execute("BEGIN")
            try:
                for ev in events[:5000]:
                    if isinstance(ev, dict) and self._one(sensor, ev):
                        n += 1
                self.db.execute("UPDATE sensors SET last_seen=?, last_ip=?, events=events+? WHERE name=?",
                                (_norm_ts(datetime.now(timezone.utc).isoformat()), peer, n, sensor))
                self.db.execute("COMMIT")
            except Exception:
                self.db.execute("ROLLBACK")
                raise
        return n

    def _one(self, sensor: str, ev: dict) -> bool:
        kind = ev.get("type")
        ts = _norm_ts(ev.get("ts"))
        raw = json.dumps(ev, ensure_ascii=False)[:4000]

        if kind == "login":
            ok = bool(ev.get("ok"))
            # USER_LOGIN auditd : la session (ses) relie la connexion aux commandes qui suivent
            sid = None
            linked = ev.get("linked")
            if ok and linked not in UNSET_SES:
                # Windows (UAC) : un compte administrateur ouvre deux LogonId liés, journalisés au même instant
                # dans un ordre quelconque. On les rattache tous deux à une seule session, quel que soit l'ordre.
                sid = self._session(sensor, str(linked), ts, create=False)
            sid = sid or self._session(sensor, ev.get("ses"), ts, ev.get("user"), ev.get("ip"), create=ok)
            if sid and ok:
                for k in (ev.get("ses"), linked):
                    if k not in UNSET_SES:
                        self.db.execute("INSERT OR REPLACE INTO vm_sessions VALUES (?,?,?,?)", (sensor, str(k), sid, ts))
            self.db.execute("INSERT INTO auth (session_id, ts, service, src_ip, username, password, method, success) VALUES (?,?,?,?,?,?,?,?)",
                            (sid, ts, f"vm:{sensor}", ev.get("ip") or "?", ev.get("user"), ev.get("secret") or "",
                             ev.get("method") or "password", int(ok)))
            self._tech(ts, sid, ev.get("ip") or "?", sensor, [VALID_ACCOUNTS if ok else BRUTE_FORCE], f"{ev.get('user')} ({ev.get('method')})")
            if ok and sid:
                self.db.execute("UPDATE sessions SET username=?, src_ip=? WHERE id=?", (ev.get("user"), ev.get("ip") or "local", sid))
            return True

        windows = self.os_of(sensor) == "windows"
        if windows:  # un simple processus ne crée pas de session : seule une connexion distante le fait
            sid = self._proc_session(sensor, ev, ts)
            if sid:
                self.db.execute("UPDATE sessions SET end_ts=? WHERE id=? AND (end_ts IS NULL OR end_ts < ?)", (ts, sid, ts))
        else:
            sid = self._session(sensor, ev.get("ses"), ts, create=kind == "exec")
        ip = self._ip_of(sid)

        if kind == "exec":
            argv = [str(a) for a in (ev.get("argv") or [])][:64]
            cmd = (str(ev.get("cmdline") or "") or " ".join(argv))[:2000] or str(ev.get("exe") or "")
            if windows:
                techs = classify_windows(cmd)
                if ev.get("guid"):
                    self.db.execute("INSERT OR REPLACE INTO vm_procs VALUES (?,?,?,?)", (sensor, ev["guid"], sid, ev.get("user")))
                user = str(ev.get("user") or "").lower()
                if sid and (user in SYSTEM_USERS or ev.get("integrity") == "System") \
                        and self._session_user(sid).lower() not in SYSTEM_USERS:
                    techs.append(T_SYSTEM)
            else:
                techs = classify_command(cmd)
                if ev.get("uid") == 0 and ev.get("auid") not in (None, 0, 4294967295):
                    techs.append(T_ROOT)
            self.db.execute("INSERT INTO vm_events (ts, sensor, session_id, type, pid, ppid, uid, exe, detail, raw) VALUES (?,?,?,?,?,?,?,?,?,?)",
                            (ts, sensor, sid, "exec", ev.get("pid"), ev.get("ppid"), ev.get("uid"), ev.get("exe"), cmd, raw))
            if sid:  # les processus système (sans session) restent dans vm_events uniquement
                self.db.execute("INSERT INTO commands (session_id, ts, service, src_ip, command, techniques) VALUES (?,?,?,?,?,?)",
                                (sid, ts, f"vm:{sensor}", ip, cmd, ids(techs)))
            self._tech(ts, sid, ip, sensor, techs, cmd)
            return True

        if kind == "net":
            port = int(ev.get("dst_port") or 0)
            techs = [T_MINING] if port in MINING_PORTS else [T_C2] if sid else []
            self.db.execute("INSERT INTO vm_events (ts, sensor, session_id, type, pid, exe, detail, dst_ip, dst_port, raw) VALUES (?,?,?,?,?,?,?,?,?,?)",
                            (ts, sensor, sid, "net", ev.get("pid"), ev.get("exe"), f"{ev.get('exe')} → {ev.get('dst_ip')}:{port}",
                             ev.get("dst_ip"), port, raw))
            self._tech(ts, sid, ip, sensor, techs, f"{ev.get('exe')} → {ev.get('dst_ip')}:{port}")
            return True

        if kind == "file":
            path = str(ev.get("path") or "")
            techs = [t for p, t in WIN_PERSIST_FILES if p in path.lower()] if windows else [t for p, t in PERSIST_PATHS if p in path]
            self.db.execute("INSERT INTO vm_events (ts, sensor, session_id, type, pid, exe, detail, path, raw) VALUES (?,?,?,?,?,?,?,?,?)",
                            (ts, sensor, sid, "file", ev.get("pid"), ev.get("exe"), f"{ev.get('op') or 'écriture'} {path}", path, raw))
            self._tech(ts, sid, ip, sensor, techs, f"{ev.get('exe')} écrit {path}")
            return True

        if kind == "reg":
            path = str(ev.get("path") or "")
            value = str(ev.get("value") or "")[:500]
            techs = [t for p, t in WIN_PERSIST_REG if p in path.lower()]
            self.db.execute("INSERT INTO vm_events (ts, sensor, session_id, type, pid, exe, detail, path, raw) VALUES (?,?,?,?,?,?,?,?,?)",
                            (ts, sensor, sid, "reg", ev.get("pid"), ev.get("exe"), f"registre {path} = {value}", path, raw))
            self._tech(ts, sid, ip, sensor, techs, f"{ev.get('exe')} écrit {path} = {value}")
            return True
        return False
