"""Honeypot Telnet : cible privilégiée des botnets IoT (Mirai et variantes)."""
import asyncio
import logging

from .. import config
from ..fakeshell import FakeShell

log = logging.getLogger("telnet")

IAC, DONT, DO, WONT, WILL, SB, SE = 255, 254, 253, 252, 251, 250, 240
ECHO, SGA = 1, 3


class TelnetLineReader:
    """Lit des lignes en filtrant les séquences de négociation Telnet (IAC)."""

    def __init__(self, reader: asyncio.StreamReader):
        self.reader = reader
        self.buf = bytearray()
        self.state = "data"
        self.last_cr = False

    def _feed(self, data: bytes) -> None:
        for b in data:
            if self.state == "data":
                if b == IAC:
                    self.state = "iac"
                elif b == 0 or (b == 10 and self.last_cr):
                    pass  # \r\0 ou \r\n : déjà traité au \r
                else:
                    self.buf.append(10 if b == 13 else b)
                self.last_cr = b == 13
            elif self.state == "iac":
                if b in (WILL, WONT, DO, DONT):
                    self.state = "opt"
                elif b == SB:
                    self.state = "sb"
                elif b == IAC:
                    self.buf.append(IAC)
                    self.state = "data"
                else:
                    self.state = "data"
            elif self.state == "opt":
                self.state = "data"
            elif self.state == "sb":
                if b == IAC:
                    self.state = "sb_iac"
            elif self.state == "sb_iac":
                self.state = "data" if b == SE else "sb"

    async def readline(self) -> str | None:
        while b"\n" not in self.buf:
            if len(self.buf) > 65536:
                break
            data = await self.reader.read(4096)
            if not data:
                return None
            self._feed(data)
        idx = self.buf.find(b"\n")
        idx = len(self.buf) if idx < 0 else idx
        line = bytes(self.buf[:idx])
        del self.buf[: idx + 1]
        return line.decode("utf-8", "replace")


def _w(writer, text: str) -> None:
    writer.write(text.replace("\r\n", "\n").replace("\n", "\r\n").encode("utf-8", "replace"))


async def handle(store, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    peer = writer.get_extra_info("peername") or ("?", 0)
    ip = peer[0]
    sid = store.session_start("telnet", ip, peer[1])
    lines = TelnetLineReader(reader)
    shell = None
    try:
        writer.write(bytes([IAC, WILL, SGA, IAC, DO, SGA]))
        user = None
        for attempt in range(1, 6):
            _w(writer, f"\n{config.HOSTNAME} login: ")
            await writer.drain()
            user = await asyncio.wait_for(lines.readline(), config.IDLE_TIMEOUT)
            if user is None:
                return
            writer.write(bytes([IAC, WILL, ECHO]))  # masque la saisie du mot de passe
            _w(writer, "Password: ")
            await writer.drain()
            pwd = await asyncio.wait_for(lines.readline(), config.IDLE_TIMEOUT)
            writer.write(bytes([IAC, WONT, ECHO]))
            if pwd is None:
                return
            user = user.strip()
            ok = (user, pwd) in config.WEAK_CREDENTIALS or attempt >= config.ACCEPT_AFTER_ATTEMPTS
            store.auth(sid, "telnet", ip, user, pwd, ok)
            if ok:
                store.session_info(sid, username=user, authenticated=1)
                break
            await asyncio.sleep(1)
            _w(writer, "\nLogin incorrect\n")
        else:
            return

        shell = FakeShell(store, sid, "telnet", ip, user or "root")
        _w(writer, "\nWelcome to Ubuntu 22.04.3 LTS (GNU/Linux 5.15.0-91-generic x86_64)\n\n")
        while not shell.closed:
            _w(writer, shell.prompt())
            await writer.drain()
            line = await asyncio.wait_for(lines.readline(), config.IDLE_TIMEOUT)
            if line is None:
                break
            _w(writer, await shell.execute(line))
    except (asyncio.TimeoutError, ConnectionError, OSError):
        pass
    finally:
        if shell:
            shell.finalize()
        store.session_end(sid)
        writer.close()


async def start(store):
    server = await asyncio.start_server(lambda r, w: handle(store, r, w), "0.0.0.0", config.TELNET_PORT)
    log.info("Telnet en écoute sur :%d", config.TELNET_PORT)
    return server
