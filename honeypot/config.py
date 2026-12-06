"""Configuration centralisée, entièrement pilotée par variables d'environnement."""
import os
from pathlib import Path


def _bool(name: str, default: bool) -> bool:
    return os.getenv(name, str(default)).strip().lower() in ("1", "true", "yes", "on")


def _int(name: str, default: int) -> int:
    return int(os.getenv(name, str(default)))


# --- Stockage -------------------------------------------------------------
DATA_DIR = Path(os.getenv("HP_DATA_DIR", "./data")).resolve()
DB_PATH = DATA_DIR / "honeypot.db"
JSON_LOG = DATA_DIR / "events.jsonl"
QUARANTINE_DIR = DATA_DIR / "quarantine"
HOST_KEY_DIR = DATA_DIR / "keys"

# --- Ports d'écoute (dans le conteneur ; Docker les mappe vers 22/23/80/21) ---
SSH_PORT = _int("HP_SSH_PORT", 2222)
TELNET_PORT = _int("HP_TELNET_PORT", 2323)
HTTP_PORT = _int("HP_HTTP_PORT", 8080)
FTP_PORT = _int("HP_FTP_PORT", 2121)
FTP_PASV_PORTS = range(_int("HP_FTP_PASV_MIN", 30000), _int("HP_FTP_PASV_MAX", 30009) + 1)
PUBLIC_IP = os.getenv("HP_PUBLIC_IP", "127.0.0.1")  # IP annoncée en mode FTP passif

ENABLED_SERVICES = [s.strip() for s in os.getenv("HP_SERVICES", "ssh,telnet,http,ftp").split(",") if s.strip()]

# --- Persona du faux serveur ----------------------------------------------
HOSTNAME = os.getenv("HP_HOSTNAME", "srv-prod-01")
SSH_VERSION = os.getenv("HP_SSH_VERSION", "OpenSSH_8.9p1 Ubuntu-3ubuntu0.6")
HTTP_SERVER_HEADER = os.getenv("HP_HTTP_SERVER", "Apache/2.4.52 (Ubuntu)")
FTP_BANNER = os.getenv("HP_FTP_BANNER", "220 (vsFTPd 3.0.5)")

# --- Politique d'authentification ----------------------------------------
# On accepte les identifiants "faibles" connus OU n'importe lesquels après N essais
# afin de laisser entrer les bots et observer la suite de l'attaque.
ACCEPT_AFTER_ATTEMPTS = _int("HP_ACCEPT_AFTER", 3)
WEAK_CREDENTIALS = {
    ("root", "root"), ("root", "123456"), ("root", "password"), ("root", "admin"),
    ("root", "toor"), ("admin", "admin"), ("admin", "1234"), ("ubuntu", "ubuntu"),
    ("pi", "raspberry"), ("user", "user"), ("test", "test"), ("oracle", "oracle"),
}
IDLE_TIMEOUT = _int("HP_IDLE_TIMEOUT", 300)

# --- Capture de malwares --------------------------------------------------
DOWNLOAD_ENABLED = _bool("HP_DOWNLOAD_ENABLED", True)
DOWNLOAD_MAX_BYTES = _int("HP_DOWNLOAD_MAX_BYTES", 10 * 1024 * 1024)
DOWNLOAD_TIMEOUT = _int("HP_DOWNLOAD_TIMEOUT", 20)
DOWNLOAD_CONCURRENCY = _int("HP_DOWNLOAD_CONCURRENCY", 3)
UPLOAD_MAX_BYTES = _int("HP_UPLOAD_MAX_BYTES", 20 * 1024 * 1024)
HTTP_BODY_MAX = _int("HP_HTTP_BODY_MAX", 64 * 1024)


def ensure_dirs() -> None:
    for d in (DATA_DIR, QUARANTINE_DIR, HOST_KEY_DIR):
        d.mkdir(parents=True, exist_ok=True)
