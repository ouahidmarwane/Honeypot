"""Honeypot SSH (asyncssh) : capture identifiants, clés publiques, commandes interactives et exec."""
import asyncio
import logging

import asyncssh

from .. import config
from ..fakeshell import FakeShell
from ..mitre import Technique

log = logging.getLogger("ssh")
_PROXY = Technique("T1090", "Proxy", "Command and Control")

MOTD = (
    "Welcome to Ubuntu 22.04.3 LTS (GNU/Linux 5.15.0-91-generic x86_64)\n\n"
    " * Documentation:  https://help.ubuntu.com\n"
    " * Management:     https://landscape.canonical.com\n"
    " * Support:        https://ubuntu.com/pro\n\n"
    "  System load:  0.08              Processes:             131\n"
    "  Usage of /:   29.4% of 78.28GB   Users logged in:       0\n"
    "  Memory usage: 34%               IPv4 address for eth0: 10.0.0.12\n\n"
    "Last login: Mon Nov  3 09:14:22 2025 from 10.0.0.5\n"
)


def _host_keys() -> list[str]:
    paths = []
    for alg, name in (("ssh-ed25519", "ssh_host_ed25519_key"), ("ssh-rsa", "ssh_host_rsa_key")):
        p = config.HOST_KEY_DIR / name
        if not p.exists():
            key = asyncssh.generate_private_key(alg, key_size=3072) if alg == "ssh-rsa" else asyncssh.generate_private_key(alg)
            key.write_private_key(str(p))
        paths.append(str(p))
    return paths


class HoneySSHServer(asyncssh.SSHServer):
    def __init__(self, store):
        self.store = store
        self.attempts = 0
        self.sid = None
        self.ip = None

    def connection_made(self, conn):
        self.conn = conn
        peer = conn.get_extra_info("peername") or ("?", 0)
        self.ip = peer[0]
        self.sid = self.store.session_start("ssh", self.ip, peer[1])
        conn.set_extra_info(hp_sid=self.sid, hp_ip=self.ip, hp_store=self.store)
        log.info("[%s] connexion SSH de %s", self.sid, self.ip)

    def connection_lost(self, exc):
        if self.sid:
            self.store.session_end(self.sid)

    def begin_auth(self, username):
        client = self.conn.get_extra_info("client_version")
        if client:
            self.store.session_info(self.sid, client_version=str(client))
        return True  # toujours exiger une authentification

    def password_auth_supported(self):
        return True

    def validate_password(self, username, password):
        self.attempts += 1
        ok = (username, password) in config.WEAK_CREDENTIALS or self.attempts >= config.ACCEPT_AFTER_ATTEMPTS
        self.store.auth(self.sid, "ssh", self.ip, username, password, ok)
        if ok:
            self.conn.set_extra_info(hp_user=username)
            self.store.session_info(self.sid, username=username, authenticated=1)
        return ok

    def connection_requested(self, dest_host, dest_port, orig_host, orig_port):
        # Tentative d'utiliser le serveur comme proxy (direct-tcpip) : journalisée puis refusée
        self.store.command(self.sid, "ssh", self.ip, f"[tunnel direct-tcpip] {dest_host}:{dest_port}",
                           [_PROXY])
        return False

    def public_key_auth_supported(self):
        return True

    def validate_public_key(self, username, key):
        # On enregistre l'empreinte de la clé (identifie un attaquant/botnet), puis on refuse
        self.store.auth(self.sid, "ssh", self.ip, username, key.get_fingerprint(), False, method="publickey")
        return False


def _out(process, text: str) -> None:
    if not text:
        return
    if process.get_terminal_type():
        text = text.replace("\r\n", "\n").replace("\n", "\r\n")
    process.stdout.write(text)


async def handle_process(process: asyncssh.SSHServerProcess) -> None:
    store = process.get_extra_info("hp_store")
    shell = FakeShell(store, process.get_extra_info("hp_sid"), "ssh",
                      process.get_extra_info("hp_ip"), process.get_extra_info("hp_user") or "root")
    try:
        if process.command:  # ssh user@host "commande"  (mode exec, très utilisé par les bots)
            _out(process, await shell.execute(process.command))
            process.exit(shell.rc)
            return

        _out(process, MOTD)
        while not shell.closed:
            _out(process, shell.prompt())
            try:
                line = await asyncio.wait_for(process.stdin.readline(), timeout=config.IDLE_TIMEOUT)
            except (asyncssh.TerminalSizeChanged, asyncssh.BreakReceived, asyncssh.SignalReceived):
                _out(process, "\n")
                continue
            if not line:  # EOF
                break
            _out(process, await shell.execute(line.rstrip("\r\n")))
        _out(process, "logout\n")
        process.exit(0)
    except (asyncio.TimeoutError, asyncssh.Error, ConnectionError, BrokenPipeError):
        process.exit(0)
    finally:
        shell.finalize()


async def start(store):
    server = await asyncssh.create_server(
        lambda: HoneySSHServer(store), "", config.SSH_PORT,
        server_host_keys=_host_keys(),
        server_version=config.SSH_VERSION,
        process_factory=handle_process,
        encoding="utf-8", errors="replace",
        login_timeout=60,
        allow_scp=False,
        agent_forwarding=False,
        x11_forwarding=False,
    )
    log.info("SSH en écoute sur :%d", config.SSH_PORT)
    return server
