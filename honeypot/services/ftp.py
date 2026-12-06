"""Honeypot FTP minimal (mode passif uniquement) : capture identifiants et fichiers uploadés (STOR)."""
import asyncio
import logging
import random

from .. import capture, config
from ..mitre import Technique

log = logging.getLogger("ftp")

T_UPLOAD = Technique("T1105", "Ingress Tool Transfer", "Command and Control")
LISTING = (
    "drwxr-xr-x    2 1000     1000         4096 Oct 28 09:14 backup\r\n"
    "-rw-r--r--    1 1000     1000       482113 Oct 28 09:14 clients_2024.xlsx\r\n"
    "-rw-r--r--    1 1000     1000         2210 Oct 21 17:40 config.php.bak\r\n"
)
PRE_AUTH_OK = {"USER", "PASS", "QUIT", "FEAT", "SYST", "AUTH", "OPTS", "NOOP", "HELP"}


class FTPSession:
    def __init__(self, store, reader, writer):
        self.store, self.reader, self.writer = store, reader, writer
        peer = writer.get_extra_info("peername") or ("?", 0)
        self.ip = peer[0]
        self.sid = store.session_start("ftp", self.ip, peer[1])
        self.user = None
        self.authed = False
        self.attempts = 0
        self.data_server = None
        self.data_fut = None

    async def send(self, line: str) -> None:
        self.writer.write((line + "\r\n").encode("utf-8", "replace"))
        await self.writer.drain()

    def _close_data(self) -> None:
        if self.data_server:
            self.data_server.close()
        self.data_server = self.data_fut = None

    async def _open_pasv(self) -> int | None:
        self._close_data()
        loop = asyncio.get_running_loop()
        ports = list(config.FTP_PASV_PORTS)
        random.shuffle(ports)
        for port in ports:
            fut = loop.create_future()

            async def on_conn(r, w, fut=fut):
                peer = w.get_extra_info("peername") or ("?",)
                if peer[0] == self.ip and not fut.done():
                    fut.set_result((r, w))
                else:
                    w.close()
            try:
                self.data_server = await asyncio.start_server(on_conn, "0.0.0.0", port)
            except OSError:
                continue
            self.data_fut = fut
            return port
        return None

    async def _data_conn(self):
        if not self.data_fut:
            await self.send("425 Use PORT or PASV first.")
            return None
        try:
            return await asyncio.wait_for(self.data_fut, 15)
        except asyncio.TimeoutError:
            await self.send("425 Failed to establish connection.")
            return None
        finally:
            if self.data_server:
                self.data_server.close()
            self.data_server = None
            self.data_fut = None

    async def run(self) -> None:
        await self.send(config.FTP_BANNER)
        while True:
            raw = await asyncio.wait_for(self.reader.readline(), config.IDLE_TIMEOUT)
            if not raw:
                return
            line = raw.decode("utf-8", "replace").strip()
            if not line:
                continue
            cmd, _, arg = line.partition(" ")
            cmd = cmd.upper()
            if cmd != "PASS":
                self.store.command(self.sid, "ftp", self.ip, line, [T_UPLOAD] if cmd == "STOR" else [])
            if not self.authed and cmd not in PRE_AUTH_OK:
                await self.send("530 Please login with USER and PASS.")
                continue
            if await self.dispatch(cmd, arg) is False:
                return

    async def dispatch(self, cmd: str, arg: str):
        if cmd == "USER":
            self.user = arg
            await self.send("331 Please specify the password.")
        elif cmd == "PASS":
            self.attempts += 1
            ok = (self.user, arg) in config.WEAK_CREDENTIALS or self.user in ("anonymous", "ftp") \
                or self.attempts >= config.ACCEPT_AFTER_ATTEMPTS
            self.store.auth(self.sid, "ftp", self.ip, self.user, arg, ok)
            if ok:
                self.authed = True
                self.store.session_info(self.sid, username=self.user, authenticated=1)
                await self.send("230 Login successful.")
            else:
                await asyncio.sleep(1)
                await self.send("530 Login incorrect.")
        elif cmd == "QUIT":
            await self.send("221 Goodbye.")
            return False
        elif cmd == "SYST":
            await self.send("215 UNIX Type: L8")
        elif cmd == "FEAT":
            await self.send("211-Features:\r\n EPSV\r\n PASV\r\n SIZE\r\n UTF8\r\n211 End")
        elif cmd in ("NOOP", "OPTS", "MODE", "STRU"):
            await self.send("200 OK.")
        elif cmd == "AUTH":
            await self.send("530 Please login with USER and PASS.")
        elif cmd == "PWD":
            await self.send('257 "/" is the current directory')
        elif cmd in ("CWD", "CDUP"):
            await self.send("250 Directory successfully changed.")
        elif cmd == "TYPE":
            await self.send("200 Switching to Binary mode." if arg.upper().startswith("I") else "200 Switching to ASCII mode.")
        elif cmd == "PASV":
            port = await self._open_pasv()
            if port is None:
                await self.send("425 Cannot open passive connection.")
            else:
                ip = config.PUBLIC_IP.replace(".", ",")
                await self.send(f"227 Entering Passive Mode ({ip},{port // 256},{port % 256}).")
        elif cmd == "EPSV":
            port = await self._open_pasv()
            await self.send(f"229 Entering Extended Passive Mode (|||{port}|)" if port else "425 Cannot open passive connection.")
        elif cmd in ("PORT", "EPRT"):
            # le mode actif obligerait le honeypot à se connecter vers l'extérieur : refusé
            await self.send("500 Illegal PORT command.")
        elif cmd in ("LIST", "NLST", "MLSD"):
            conn = await self._data_conn()
            if conn:
                await self.send("150 Here comes the directory listing.")
                r, w = conn
                w.write(LISTING.encode())
                await w.drain()
                w.close()
                await self.send("226 Directory send OK.")
        elif cmd == "STOR":
            conn = await self._data_conn()
            if conn:
                await self.send("150 Ok to send data.")
                r, w = conn
                buf = bytearray()
                while len(buf) <= config.UPLOAD_MAX_BYTES:
                    chunk = await asyncio.wait_for(r.read(65536), 60)
                    if not chunk:
                        break
                    buf.extend(chunk)
                w.close()
                if buf:
                    capture.save_artifact(self.store, bytes(buf), self.sid, "ftp", self.ip, f"ftp:{arg}", "upload")
                await self.send("226 Transfer complete.")
        elif cmd in ("RETR", "SIZE", "MDTM"):
            await self.send("550 Failed to open file.")
        elif cmd in ("DELE", "MKD", "RMD", "RNFR", "RNTO", "SITE"):
            await self.send("550 Permission denied.")
        else:
            await self.send("500 Unknown command.")
        return True

    def close(self) -> None:
        self._close_data()
        self.store.session_end(self.sid)
        self.writer.close()


async def handle(store, reader, writer):
    s = FTPSession(store, reader, writer)
    try:
        await s.run()
    except (asyncio.TimeoutError, ConnectionError, OSError):
        pass
    finally:
        s.close()


async def start(store):
    server = await asyncio.start_server(lambda r, w: handle(store, r, w), "0.0.0.0", config.FTP_PORT)
    log.info("FTP en écoute sur :%d", config.FTP_PORT)
    return server
