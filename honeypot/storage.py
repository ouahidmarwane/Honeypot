"""Journalisation double : JSON Lines (brut, pour SIEM/ELK) + SQLite (pour le dashboard)."""
import json
import sqlite3
import threading
import uuid
from datetime import datetime, timezone

from . import config
from .mitre import BRUTE_FORCE, VALID_ACCOUNTS, ids

SCHEMA = """
CREATE TABLE IF NOT EXISTS sessions (
    id TEXT PRIMARY KEY, service TEXT, src_ip TEXT, src_port INTEGER,
    start_ts TEXT, end_ts TEXT, username TEXT, client_version TEXT,
    authenticated INTEGER DEFAULT 0
);
CREATE TABLE IF NOT EXISTS auth (
    id INTEGER PRIMARY KEY AUTOINCREMENT, session_id TEXT, ts TEXT, service TEXT,
    src_ip TEXT, username TEXT, password TEXT, method TEXT, success INTEGER
);
CREATE TABLE IF NOT EXISTS commands (
    id INTEGER PRIMARY KEY AUTOINCREMENT, session_id TEXT, ts TEXT, service TEXT,
    src_ip TEXT, command TEXT, techniques TEXT
);
CREATE TABLE IF NOT EXISTS files (
    id INTEGER PRIMARY KEY AUTOINCREMENT, session_id TEXT, ts TEXT, service TEXT,
    src_ip TEXT, sha256 TEXT, size INTEGER, filetype TEXT, source TEXT, method TEXT
);
CREATE TABLE IF NOT EXISTS http_requests (
    id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT, src_ip TEXT, method TEXT, path TEXT,
    query TEXT, user_agent TEXT, body TEXT, techniques TEXT
);
CREATE TABLE IF NOT EXISTS techniques (
    id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT, session_id TEXT, src_ip TEXT,
    service TEXT, technique_id TEXT, evidence TEXT
);
CREATE INDEX IF NOT EXISTS idx_auth_ip ON auth(src_ip);
CREATE INDEX IF NOT EXISTS idx_cmd_session ON commands(session_id);
CREATE INDEX IF NOT EXISTS idx_tech_id ON techniques(technique_id);
CREATE INDEX IF NOT EXISTS idx_auth_ts ON auth(ts);
CREATE INDEX IF NOT EXISTS idx_cmd_ts ON commands(ts);
CREATE INDEX IF NOT EXISTS idx_http_ts ON http_requests(ts);
CREATE INDEX IF NOT EXISTS idx_files_ts ON files(ts);
CREATE INDEX IF NOT EXISTS idx_sessions_start ON sessions(start_ts);
CREATE INDEX IF NOT EXISTS idx_tech_ts ON techniques(ts);
"""


def now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class Store:
    def __init__(self, db_path=None, json_path=None):
        self.db_path = db_path or config.DB_PATH
        self.json_path = json_path or config.JSON_LOG
        self._lock = threading.Lock()
        self._db = sqlite3.connect(self.db_path, check_same_thread=False, isolation_level=None)
        self._db.execute("PRAGMA journal_mode=WAL")
        self._db.executescript(SCHEMA)
        self._json = open(self.json_path, "a", encoding="utf-8")

    # -- bas niveau --------------------------------------------------------
    def _emit(self, event: str, **fields) -> None:
        rec = {"ts": now(), "event": event, **fields}
        with self._lock:
            self._json.write(json.dumps(rec, ensure_ascii=False) + "\n")
            self._json.flush()

    def _exec(self, sql: str, params: tuple) -> None:
        with self._lock:
            self._db.execute(sql, params)

    def _techniques(self, session_id, src_ip, service, techs, evidence) -> None:
        for t in techs:
            self._exec(
                "INSERT INTO techniques (ts, session_id, src_ip, service, technique_id, evidence) VALUES (?,?,?,?,?,?)",
                (now(), session_id, src_ip, service, t.id, evidence[:500]),
            )

    # -- API ---------------------------------------------------------------
    def session_start(self, service: str, src_ip: str, src_port: int) -> str:
        sid = uuid.uuid4().hex[:16]
        self._exec(
            "INSERT INTO sessions (id, service, src_ip, src_port, start_ts) VALUES (?,?,?,?,?)",
            (sid, service, src_ip, src_port, now()),
        )
        self._emit("session.start", session=sid, service=service, src_ip=src_ip, src_port=src_port)
        return sid

    def session_end(self, sid: str) -> None:
        self._exec("UPDATE sessions SET end_ts=? WHERE id=?", (now(), sid))
        self._emit("session.end", session=sid)

    def session_info(self, sid: str, **fields) -> None:
        allowed = {"username", "client_version", "authenticated"}
        for k, v in fields.items():
            if k in allowed:
                self._exec(f"UPDATE sessions SET {k}=? WHERE id=?", (v, sid))
        self._emit("session.info", session=sid, **fields)

    def auth(self, sid, service, src_ip, username, password, success, method="password") -> None:
        self._exec(
            "INSERT INTO auth (session_id, ts, service, src_ip, username, password, method, success) VALUES (?,?,?,?,?,?,?,?)",
            (sid, now(), service, src_ip, username, password, method, int(success)),
        )
        self._emit("auth", session=sid, service=service, src_ip=src_ip, username=username,
                   password=password, method=method, success=bool(success))
        self._techniques(sid, src_ip, service, [VALID_ACCOUNTS if success else BRUTE_FORCE], f"{username}:{password}")

    def command(self, sid, service, src_ip, cmd, techs) -> None:
        self._exec(
            "INSERT INTO commands (session_id, ts, service, src_ip, command, techniques) VALUES (?,?,?,?,?,?)",
            (sid, now(), service, src_ip, cmd, ids(techs)),
        )
        self._emit("command", session=sid, service=service, src_ip=src_ip, command=cmd,
                   techniques=[t.id for t in techs])
        self._techniques(sid, src_ip, service, techs, cmd)

    def file(self, sid, service, src_ip, sha256, size, filetype, source, method) -> None:
        self._exec(
            "INSERT INTO files (session_id, ts, service, src_ip, sha256, size, filetype, source, method) VALUES (?,?,?,?,?,?,?,?,?)",
            (sid, now(), service, src_ip, sha256, size, filetype, source, method),
        )
        self._emit("file", session=sid, service=service, src_ip=src_ip, sha256=sha256, size=size,
                   filetype=filetype, source=source, method=method)

    def http(self, src_ip, method, path, query, user_agent, body, techs) -> None:
        self._exec(
            "INSERT INTO http_requests (ts, src_ip, method, path, query, user_agent, body, techniques) VALUES (?,?,?,?,?,?,?,?)",
            (now(), src_ip, method, path, query, user_agent, body, ids(techs)),
        )
        self._emit("http", src_ip=src_ip, method=method, path=path, query=query,
                   user_agent=user_agent, body=body, techniques=[t.id for t in techs])
        self._techniques(None, src_ip, "http", techs, f"{method} {path}?{query}")

    def close(self) -> None:
        self._json.close()
        self._db.close()
