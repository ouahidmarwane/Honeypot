import sqlite3
from datetime import datetime, timedelta, timezone

from dashboard import demo_live
from honeypot.storage import SCHEMA


def _db(tmp_path):
    path = tmp_path / "honeypot.db"
    con = sqlite3.connect(path)
    con.executescript(SCHEMA)
    con.close()
    return path


def _count(path):
    con = sqlite3.connect(path)
    n = sum(con.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0] for t in ("auth", "http_requests"))
    con.close()
    return n


def test_paused_by_default_and_generates_nothing(tmp_path):
    path = _db(tmp_path)
    assert not demo_live.is_running(path)
    assert demo_live.tick(path) == 0
    assert _count(path) == 0


def test_start_generates_and_stop_halts(tmp_path):
    path = _db(tmp_path)
    demo_live.set_running(path, True)
    assert demo_live.is_running(path)
    assert _count(path) >= 1  # premier événement immédiat

    # simule 2 minutes d'absence : rattrapage plafonné
    con = sqlite3.connect(path)
    past = (datetime.now(timezone.utc) - timedelta(minutes=2)).isoformat(timespec="seconds")
    con.execute("UPDATE demo_live SET last_tick=?", (past,))
    con.commit()
    con.close()
    added = demo_live.tick(path)
    assert 1 <= added <= demo_live.MAX_PER_TICK
    assert demo_live.tick(path) <= 1  # période déjà générée : pas de rattrapage en double

    demo_live.set_running(path, False)
    before = _count(path)
    assert demo_live.tick(path) == 0
    assert _count(path) == before
