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


def test_no_inline_event_handlers_in_frontend():
    root = os.path.join(os.path.dirname(dash.__file__))
    import re
    rx = re.compile(r"\son(load|error|click|submit|mouse\w+|key\w+)\s*=", re.I)
    for folder in ("templates", "static"):
        for name in os.listdir(os.path.join(root, folder)):
            if name.endswith((".html", ".js")):
                with open(os.path.join(root, folder, name), encoding="utf-8") as f:
                    assert not rx.search(f.read()), f"gestionnaire inline interdit par la CSP dans {folder}/{name}"
