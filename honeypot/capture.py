"""Capture des outils des attaquants : fichiers téléchargés (wget/curl), uploadés (FTP)
ou écrits via redirection shell. Tout est stocké INERTE en quarantaine (nom = SHA-256,
permissions 0400, jamais exécuté).

Le téléchargeur est protégé contre le SSRF : seules les adresses IP publiques
(is_global) sont contactées, redirections vérifiées une à une.
"""
import asyncio
import hashlib
import ipaddress
import logging
import os
import socket
import time
from urllib.parse import urljoin, urlparse

import aiohttp

from . import config

log = logging.getLogger("capture")

_sem = asyncio.Semaphore(config.DOWNLOAD_CONCURRENCY)
_recent: dict[str, tuple[float, str | None]] = {}
DEDUP_SECONDS = 3600


def guess_type(data: bytes) -> str:
    head = data[:16]
    if head.startswith(b"\x7fELF"):
        arch = {3: "x86", 8: "MIPS", 20: "PowerPC", 40: "ARM", 62: "x86-64", 183: "AArch64"}
        machine = int.from_bytes(data[18:20], "little" if data[5:6] == b"\x01" else "big") if len(data) >= 20 else 0
        return f"ELF {arch.get(machine, f'machine={machine}')}"
    if head.startswith(b"#!"):
        return "script " + data[:60].split(b"\n")[0].decode("latin-1")
    if head.startswith(b"MZ"):
        return "PE (Windows)"
    if head.startswith(b"\x1f\x8b"):
        return "gzip"
    if head.startswith(b"PK\x03\x04"):
        return "zip"
    if head.startswith(b"ssh-") or b"ssh-rsa " in data[:200] or b"ssh-ed25519 " in data[:200]:
        return "ssh public key"
    try:
        data[:2048].decode("utf-8")
        return "text"
    except UnicodeDecodeError:
        return "binary"


def save_artifact(store, data: bytes, sid, service, src_ip, source: str, method: str) -> str:
    sha = hashlib.sha256(data).hexdigest()
    path = config.QUARANTINE_DIR / sha
    if not path.exists():
        path.write_bytes(data)
        os.chmod(path, 0o400)
    store.file(sid, service, src_ip, sha, len(data), guess_type(data), source, method)
    log.info("artifact %s (%d bytes) from %s via %s", sha[:12], len(data), source, method)
    return sha


async def _is_public(host: str, port: int) -> bool:
    try:
        infos = await asyncio.get_running_loop().getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except OSError:
        return False
    addrs = {ipaddress.ip_address(i[4][0]) for i in infos}
    return bool(addrs) and all(a.is_global for a in addrs)


async def _fetch(url: str) -> bytes | None:
    timeout = aiohttp.ClientTimeout(total=config.DOWNLOAD_TIMEOUT)
    headers = {"User-Agent": "Wget/1.21.2"}
    async with aiohttp.ClientSession(timeout=timeout, headers=headers) as http:
        for _ in range(4):  # URL initiale + 3 redirections max
            u = urlparse(url)
            if u.scheme not in ("http", "https") or not u.hostname:
                return None
            port = u.port or (443 if u.scheme == "https" else 80)
            if not await _is_public(u.hostname, port):
                log.warning("download refusé (adresse non publique): %s", url)
                return None
            async with http.get(url, allow_redirects=False, ssl=False) as r:
                if r.status in (301, 302, 303, 307, 308) and "Location" in r.headers:
                    url = urljoin(url, r.headers["Location"])
                    continue
                if r.status != 200:
                    return None
                buf = bytearray()
                async for chunk in r.content.iter_chunked(65536):
                    buf.extend(chunk)
                    if len(buf) > config.DOWNLOAD_MAX_BYTES:
                        log.warning("download tronqué (taille max): %s", url)
                        break
                return bytes(buf)
    return None


async def download(store, url: str, sid, service, src_ip) -> str | None:
    """Télécharge l'URL fournie par l'attaquant et la met en quarantaine. Retourne le SHA-256."""
    if not config.DOWNLOAD_ENABLED:
        return None
    t = time.time()
    last_t, last_sha = _recent.get(url, (0.0, None))
    if t - last_t < DEDUP_SECONDS:
        return last_sha  # déjà récupéré récemment : pas de nouveau téléchargement
    _recent[url] = (t, None)
    async with _sem:
        try:
            data = await _fetch(url)
        except (aiohttp.ClientError, asyncio.TimeoutError, ValueError, OSError) as e:
            log.info("download échoué %s: %s", url, e)
            return None
    if not data:
        return None
    sha = save_artifact(store, data, sid, service, src_ip, url, "download")
    _recent[url] = (t, sha)
    return sha


def read_artifact(sha: str) -> bytes | None:
    p = config.QUARANTINE_DIR / sha
    return p.read_bytes() if p.exists() else None


def spawn_download(store, url, sid, service, src_ip) -> None:
    """Lance le téléchargement en tâche de fond (l'attaquant ne doit pas attendre)."""
    task = asyncio.get_running_loop().create_task(download(store, url, sid, service, src_ip))
    _tasks.add(task)
    task.add_done_callback(_tasks.discard)


_tasks: set[asyncio.Task] = set()
