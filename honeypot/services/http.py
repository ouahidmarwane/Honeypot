"""Honeypot HTTP : fausses pages d'admin (WordPress, phpMyAdmin), honeytokens (.env),
journalisation de toutes les requêtes et capture des charges utiles d'exploitation."""
import logging
import re
from urllib.parse import unquote_plus

from aiohttp import web

from .. import capture, config
from ..mitre import classify_http

log = logging.getLogger("http")

URL_RX = re.compile(r"(?:https?|ftp)://[^\s'\"<>;|`)(\\]+", re.I)
DROPPER_RX = re.compile(r"\b(wget|curl|tftp|busybox)\b", re.I)

LOGIN_PAGE = """<!DOCTYPE html><html><head><title>{title}</title>
<style>body{{font-family:Arial;background:#f1f1f1}}form{{width:320px;margin:80px auto;background:#fff;padding:24px;box-shadow:0 1px 3px #0003}}
input{{width:100%;padding:8px;margin:6px 0 14px;box-sizing:border-box}}button{{background:#2271b1;color:#fff;border:0;padding:8px 16px}}</style>
</head><body><form method="post" action="{action}"><h2>{title}</h2>
<label>Username</label><input name="{user_field}"><label>Password</label><input type="password" name="{pass_field}">
{error}<button type="submit">Log In</button></form></body></html>"""

APACHE_404 = """<!DOCTYPE HTML PUBLIC "-//IETF//DTD HTML 2.0//EN">
<html><head><title>404 Not Found</title></head><body><h1>Not Found</h1>
<p>The requested URL was not found on this server.</p><hr>
<address>{server} Server at {host} Port 80</address></body></html>"""

# Honeytokens : faux secrets. Toute réutilisation ultérieure = preuve d'exfiltration.
FAKE_ENV = """APP_ENV=production
APP_DEBUG=false
APP_KEY=base64:Q2FuYXJ5VG9rZW5Ib25leXBvdEZha2VLZXkxMjM0NTY=
DB_CONNECTION=mysql
DB_HOST=10.0.0.21
DB_DATABASE=prod_shop
DB_USERNAME=shop_admin
DB_PASSWORD=Sh0p!Pr0d#2024
AWS_ACCESS_KEY_ID=AKIAHONEYPOT7EXAMPLE
AWS_SECRET_ACCESS_KEY=hP7kq2Xv9Rt4LmN8sW1zYb6Cd3Fg5Jh0EXAMPLEKEY
MAIL_PASSWORD=Mailgun-key-3ax6xnjp29jd6fds4gc373sgvjxteol0
"""

ROBOTS = "User-agent: *\nDisallow: /admin/\nDisallow: /backup/\nDisallow: /phpmyadmin/\n"

LOGIN_ROUTES = {
    "/wp-login.php": ("WordPress › Log In", "log", "pwd"),
    "/wp-admin": ("WordPress › Log In", "log", "pwd"),
    "/phpmyadmin": ("phpMyAdmin", "pma_username", "pma_password"),
    "/admin": ("Administration", "username", "password"),
    "/login": ("Sign in", "username", "password"),
    "/": ("Intranet - Sign in", "username", "password"),
}


def make_app(store) -> web.Application:
    @web.middleware
    async def logger(request: web.Request, handler):
        ip = request.remote or "?"
        body = ""
        if request.can_read_body:
            raw = await request.content.read(config.HTTP_BODY_MAX)
            body = raw.decode("utf-8", "replace")
        request["hp_body"] = body
        ua = request.headers.get("User-Agent", "")
        query = request.query_string
        target = unquote_plus(request.path_qs)
        decoded_body = unquote_plus(body)
        headers = "\n".join(f"{k}: {v}" for k, v in request.headers.items())
        # Les en-têtes sont inclus : Shellshock / Log4Shell y injectent souvent la charge utile
        techs = classify_http(request.method, target, f"{decoded_body}\n{headers}", ua)
        store.http(ip, request.method, request.path, query, ua, body[:8192], techs)

        # Charge utile d'exploitation contenant un dropper -> récupérer le malware
        blob = f"{target}\n{decoded_body}\n{headers}"
        if DROPPER_RX.search(blob):
            for url in set(URL_RX.findall(blob)):
                capture.spawn_download(store, url, None, "http", ip)
        return await handler(request)

    async def set_headers(request, response):
        response.headers["Server"] = config.HTTP_SERVER_HEADER
        response.headers["X-Powered-By"] = "PHP/7.4.33"

    async def login(request: web.Request):
        key = "/" + request.path.strip("/").split("/")[0] if request.path != "/" else "/"
        if request.path.startswith("/wp-login"):
            key = "/wp-login.php"
        title, uf, pf = LOGIN_ROUTES.get(key, LOGIN_ROUTES["/login"])
        error = ""
        if request.method == "POST":
            form = dict(p.split("=", 1) if "=" in p else (p, "") for p in request["hp_body"].split("&"))
            user = unquote_plus(form.get(uf, form.get("username", "")))
            pwd = unquote_plus(form.get(pf, form.get("password", "")))
            if user or pwd:
                store.auth(None, "http", request.remote, user, pwd, False, method=f"form {request.path}")
            error = '<p style="color:#d63638">Error: the password you entered is incorrect.</p>'
        html = LOGIN_PAGE.format(title=title, action=request.path, user_field=uf, pass_field=pf, error=error)
        return web.Response(text=html, content_type="text/html")

    async def env(request):
        return web.Response(text=FAKE_ENV, content_type="text/plain")

    async def robots(request):
        return web.Response(text=ROBOTS, content_type="text/plain")

    async def fallback(request: web.Request):
        path = request.path.rstrip("/") or "/"
        first = "/" + path.strip("/").split("/")[0] if path != "/" else "/"
        if path.startswith("/wp-login") or first in LOGIN_ROUTES:
            return await login(request)
        html = APACHE_404.format(server=config.HTTP_SERVER_HEADER, host=request.host.split(":")[0])
        return web.Response(status=404, text=html, content_type="text/html")

    app = web.Application(middlewares=[logger], client_max_size=config.HTTP_BODY_MAX)
    app.on_response_prepare.append(set_headers)
    app.router.add_route("*", "/.env", env)
    app.router.add_route("*", "/robots.txt", robots)
    app.router.add_route("*", "/{tail:.*}", fallback)
    return app


async def start(store):
    runner = web.AppRunner(make_app(store), access_log=None)
    await runner.setup()
    site = web.TCPSite(runner, "0.0.0.0", config.HTTP_PORT)
    await site.start()
    log.info("HTTP en écoute sur :%d", config.HTTP_PORT)
    return runner
