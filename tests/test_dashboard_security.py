import os

os.environ.setdefault("HP_DASH_PASSWORD", "test-password-long-enough")

from dashboard import app as dash  # noqa: E402


def test_security_headers_on_every_response():
    r = dash.app.test_client().get("/")  # même une réponse 401 / 503 porte les en-têtes
    csp = r.headers["Content-Security-Policy"]
    assert "script-src 'self' https://cdn.jsdelivr.net" in csp
    assert "'unsafe-inline'" not in csp.split("script-src", 1)[1].split(";")[0]  # aucun script inline
    assert "frame-ancestors 'none'" in csp
    assert r.headers["X-Content-Type-Options"] == "nosniff"
    assert r.headers["Referrer-Policy"] == "no-referrer"


def test_login_page_flow():
    c = dash.app.test_client()
    r = c.get("/sessions")
    assert r.status_code == 302 and r.headers["Location"].startswith("/login?next=/sessions")
    assert c.get("/api/map/live").status_code == 401           # API : 401 JSON, pas de redirection
    assert c.get("/login").status_code == 200
    # sans jeton CSRF : refusé
    assert c.post("/login", data={"username": "analyst", "password": "test-password-long-enough"}).status_code == 403
    bad = c.post("/login", data={"username": "analyst", "password": "nope", "csrf": dash.csrf_token()})
    assert bad.status_code == 401 and "incorrect" in bad.data.decode()
    ok = c.post("/login", data={"username": "analyst", "password": "test-password-long-enough",
                                "csrf": dash.csrf_token(), "next": "//evil.example/"})
    assert ok.status_code == 302 and ok.headers["Location"] == "/"  # redirection ouverte refusée
    assert c.get("/login").status_code == 302                    # déjà connecté
    c.post("/logout", data={"csrf": dash.csrf_token()})
    assert c.get("/sessions").status_code == 302


def test_login_rate_limit():
    dash._login_fails.clear()
    c = dash.app.test_client()
    for _ in range(dash.LOGIN_MAX_FAILS):
        c.post("/login", data={"username": "x", "password": "y", "csrf": dash.csrf_token()})
    r = c.post("/login", data={"username": "analyst", "password": "test-password-long-enough", "csrf": dash.csrf_token()})
    assert r.status_code == 429
    dash._login_fails.clear()


def test_no_inline_event_handlers_in_frontend():
    root = os.path.join(os.path.dirname(dash.__file__))
    import re
    rx = re.compile(r"\son(load|error|click|submit|mouse\w+|key\w+)\s*=", re.I)
    for folder in ("templates", "static"):
        for name in os.listdir(os.path.join(root, folder)):
            if name.endswith((".html", ".js")):
                with open(os.path.join(root, folder, name), encoding="utf-8") as f:
                    assert not rx.search(f.read()), f"gestionnaire inline interdit par la CSP dans {folder}/{name}"
