"""Géolocalisation des IP attaquantes pour la carte du monde.

- Sources réelles : base hors ligne DB-IP « IP to City Lite » (gratuite, CC BY 4.0, format .mmdb),
  téléchargée par scripts/fetch_geo.py. Aucune IP n'est envoyée à un service externe.
- Source Démo : les IP fictives (RFC 5737) ne sont géolocalisables nulle part ; chacune reçoit une ville
  plausible tirée de son hash (toujours la même pour une IP donnée), clairement signalée comme fictive.
"""
import hashlib
import ipaddress
import os
from functools import lru_cache
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
GEOIP_DB = Path(os.getenv("HP_GEOIP_DB", ROOT / "geoip" / "dbip-city-lite.mmdb"))

# (ville, code pays, pays, lat, lon, poids) : origines fréquentes des attaques sur les honeypots publics
DEMO_CITIES = [
    ("Pékin", "CN", "Chine", 39.90, 116.40, 9), ("Shanghai", "CN", "Chine", 31.23, 121.47, 7),
    ("Shenzhen", "CN", "Chine", 22.54, 114.06, 5), ("Hong Kong", "HK", "Hong Kong", 22.32, 114.17, 3),
    ("Moscou", "RU", "Russie", 55.76, 37.62, 6), ("Saint-Pétersbourg", "RU", "Russie", 59.93, 30.36, 3),
    ("Ashburn", "US", "États-Unis", 39.04, -77.49, 6), ("Los Angeles", "US", "États-Unis", 34.05, -118.24, 3),
    ("New York", "US", "États-Unis", 40.71, -74.01, 3), ("Dallas", "US", "États-Unis", 32.78, -96.80, 2),
    ("São Paulo", "BR", "Brésil", -23.55, -46.63, 5), ("Hanoï", "VN", "Viêt Nam", 21.03, 105.85, 3),
    ("Hô Chi Minh-Ville", "VN", "Viêt Nam", 10.82, 106.63, 3), ("Bombay", "IN", "Inde", 19.08, 72.88, 4),
    ("Bangalore", "IN", "Inde", 12.97, 77.59, 3), ("Jakarta", "ID", "Indonésie", -6.21, 106.85, 3),
    ("Séoul", "KR", "Corée du Sud", 37.57, 126.98, 4), ("Taipei", "TW", "Taïwan", 25.03, 121.57, 2),
    ("Amsterdam", "NL", "Pays-Bas", 52.37, 4.90, 4), ("Francfort", "DE", "Allemagne", 50.11, 8.68, 3),
    ("Paris", "FR", "France", 48.86, 2.35, 2), ("Londres", "GB", "Royaume-Uni", 51.51, -0.13, 2),
    ("Singapour", "SG", "Singapour", 1.35, 103.82, 3), ("Téhéran", "IR", "Iran", 35.69, 51.39, 2),
    ("Istanbul", "TR", "Turquie", 41.01, 28.98, 2), ("Kiev", "UA", "Ukraine", 50.45, 30.52, 2),
    ("Bucarest", "RO", "Roumanie", 44.43, 26.10, 2), ("Lagos", "NG", "Nigeria", 6.52, 3.38, 1),
    ("Le Caire", "EG", "Égypte", 30.04, 31.24, 1), ("Casablanca", "MA", "Maroc", 33.57, -7.59, 1),
    ("Mexico", "MX", "Mexique", 19.43, -99.13, 1), ("Bogota", "CO", "Colombie", 4.71, -74.07, 1),
    ("Tokyo", "JP", "Japon", 35.68, 139.69, 2), ("Bangkok", "TH", "Thaïlande", 13.76, 100.50, 2),
    ("Manille", "PH", "Philippines", 14.60, 120.98, 1), ("Sydney", "AU", "Australie", -33.87, 151.21, 1),
    ("Johannesburg", "ZA", "Afrique du Sud", -26.20, 28.05, 1), ("Toronto", "CA", "Canada", 43.65, -79.38, 1),
]
_DEMO_WHEEL = [c for c in DEMO_CITIES for _ in range(c[5])]

DEMO_TARGET = {"lat": 50.11, "lon": 8.68, "label": "Francfort, fictif"}

_reader = None


def _db():
    """Lecteur .mmdb ouvert une seule fois ; None si la base ou le module maxminddb est absent."""
    global _reader
    if _reader is None:
        try:
            import maxminddb
            _reader = maxminddb.open_database(str(GEOIP_DB)) if GEOIP_DB.exists() else False
        except ImportError:
            _reader = False
    return _reader or None


def available() -> bool:
    return _db() is not None


def _demo(ip: str) -> dict:
    h = int(hashlib.sha1(ip.encode()).hexdigest(), 16)
    city, cc, country, lat, lon, _ = _DEMO_WHEEL[h % len(_DEMO_WHEEL)]
    # léger décalage pour que les IP d'une même ville ne se superposent pas exactement
    jlat = ((h >> 16) % 1000 / 1000 - .5) * 1.6
    jlon = ((h >> 32) % 1000 / 1000 - .5) * 1.6
    return {"lat": round(lat + jlat, 2), "lon": round(lon + jlon, 2), "city": city, "cc": cc, "country": country}


@lru_cache(maxsize=20000)
def locate(ip: str, demo: bool = False):
    """{lat, lon, city, cc, country} ou None (IP privée, invalide, ou base GeoIP absente)."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return None
    if demo:
        return _demo(ip)
    if not addr.is_global:
        return None
    reader = _db()
    if not reader:
        return None
    try:
        rec = reader.get(ip) or {}
    except ValueError:
        return None
    loc = rec.get("location") or {}
    if loc.get("latitude") is None:
        return None
    names = (rec.get("country") or {}).get("names") or {}
    cnames = (rec.get("city") or {}).get("names") or {}
    return {"lat": round(loc["latitude"], 2), "lon": round(loc["longitude"], 2),
            "city": cnames.get("fr") or cnames.get("en") or "",
            "cc": (rec.get("country") or {}).get("iso_code") or "??",
            "country": names.get("fr") or names.get("en") or "Inconnu"}


def target(demo: bool, public_ip: str = None):
    """Position du honeypot (point d'arrivée des attaques) : HP_MAP_TARGET="lat,lon,libellé", sinon GeoIP de l'IP publique."""
    if demo:
        return DEMO_TARGET
    env = os.getenv("HP_MAP_TARGET")
    if env:
        parts = env.split(",", 2)
        try:
            return {"lat": float(parts[0]), "lon": float(parts[1]), "label": parts[2].strip() if len(parts) > 2 else "honeypot"}
        except (ValueError, IndexError):
            pass
    loc = locate(public_ip) if public_ip else None
    if loc:
        return {"lat": loc["lat"], "lon": loc["lon"], "label": loc["city"] or loc["country"]}
    return None
